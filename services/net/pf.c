/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Packet Filter (pf) Service: Per-VNET Firewall, Stateful Inspection,
 * NAT/RDR, Tables, Transactional Rulesets, /dev/pf Device, and FreeBSD 16.0
 * Generic Netlink ("pfctl") Control Plane (docs/lld/pf.md).
 * Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <lib/pf.h>
#include <mb/mem.h>
#include <services/netstack.h>
#include <services/pf.h>
#include <stdatomic.h>

/* ---------------- Constants Matching netpfil/pf/pf.h & pf_nl.h ---------------- */

constexpr size_t PF_NUM_RULESETS = 5U; /* SCRUB, FILTER, NAT, BINAT, RDR */
constexpr size_t PF_MAX_RULES = 64U;
constexpr size_t PF_MAX_STATES = 256U;
constexpr size_t PF_MAX_TABLES = 16U;
constexpr size_t PF_MAX_TABLE_ADDRS = 64U;
constexpr size_t PF_MAX_POOL_ADDRS = 16U;

constexpr uint16_t PF_NLA_F_NESTED = 0x8000U;
constexpr uint16_t PF_NLA_TYPE_MASK = 0x3FFFU;

/* Generic Netlink command IDs (matching netpfil/pf/pf_nl.h) */
constexpr uint8_t CMD_GETSTATES = 1U;
constexpr uint8_t CMD_GETCREATORS = 2U;
constexpr uint8_t CMD_START = 3U;
constexpr uint8_t CMD_STOP = 4U;
constexpr uint8_t CMD_ADDRULE = 5U;
constexpr uint8_t CMD_GETRULES = 6U;
constexpr uint8_t CMD_GETRULE = 7U;
constexpr uint8_t CMD_CLRSTATES = 8U;
constexpr uint8_t CMD_KILLSTATES = 9U;
constexpr uint8_t CMD_SET_STATUSIF = 10U;
constexpr uint8_t CMD_GET_STATUS = 11U;
constexpr uint8_t CMD_CLEAR_STATUS = 12U;
constexpr uint8_t CMD_NATLOOK = 13U;
constexpr uint8_t CMD_SET_DEBUG = 14U;
constexpr uint8_t CMD_SET_TIMEOUT = 15U;
constexpr uint8_t CMD_GET_TIMEOUT = 16U;
constexpr uint8_t CMD_SET_LIMIT = 17U;
constexpr uint8_t CMD_GET_LIMIT = 18U;
constexpr uint8_t CMD_BEGIN_ADDRS = 19U;
constexpr uint8_t CMD_ADD_ADDR = 20U;
constexpr uint8_t CMD_GET_ADDRS = 21U;
constexpr uint8_t CMD_GET_ADDR = 22U;
constexpr uint8_t CMD_GET_RULESETS = 23U;
constexpr uint8_t CMD_GET_RULESET = 24U;
constexpr uint8_t CMD_GET_SRCNODES = 25U;
constexpr uint8_t CMD_CLEAR_TABLES = 26U;
constexpr uint8_t CMD_ADD_TABLE = 27U;
constexpr uint8_t CMD_DEL_TABLE = 28U;
constexpr uint8_t CMD_GET_TSTATS = 29U;
constexpr uint8_t CMD_CLR_TSTATS = 30U;
constexpr uint8_t CMD_CLR_ADDRS = 31U;
constexpr uint8_t CMD_TABLE_ADD_ADDR = 32U;
constexpr uint8_t CMD_TABLE_DEL_ADDR = 33U;
constexpr uint8_t CMD_TABLE_SET_ADDR = 34U;
constexpr uint8_t CMD_TABLE_GET_ADDR = 35U;
constexpr uint8_t CMD_TABLE_GET_ASTATS = 36U;
constexpr uint8_t CMD_TABLE_CLEAR_ASTATS = 37U;
constexpr uint8_t CMD_TABLE_TEST_ADDRS = 47U;
constexpr uint8_t CMD_INA_DEFINE = 48U;
constexpr uint8_t CMD_OSFP_FLUSH = 49U;
constexpr uint8_t CMD_OSFP_GET = 50U;
constexpr uint8_t CMD_OSFP_ADD = 51U;
constexpr uint8_t CMD_BEGIN = 52U;
constexpr uint8_t CMD_COMMIT = 53U;
constexpr uint8_t CMD_ROLLBACK = 54U;

/* ---------------- Internal Per-VNET pf Structures ---------------- */

typedef struct {
    uint8_t af;
    uint8_t addr_type;
    uint8_t addr[16];
    uint8_t mask[16];
    char ifname[16];
    char tblname[64];
} pf_pool_addr_t;

typedef struct {
    mb_pf_rule_core_t core;
    uint16_t raw_src_port[2]; /* wire byte order for faithful GETRULE roundtrip */
    uint16_t raw_dst_port[2];
    uint8_t natpass;
    uint8_t naf;
    uint16_t rdr_proxy_port[2];
    uint16_t nat_proxy_port[2];
    bool has_pool_addr;
    pf_pool_addr_t pool_addr;
    uint64_t packets_in;
    uint64_t packets_out;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint64_t evaluations;
    uint64_t states_cur;
    uint64_t states_tot;
} pf_rule_t;

typedef struct {
    uint32_t ticket;
    size_t count;
    pf_rule_t rules[PF_MAX_RULES];
} pf_ruleset_t;

typedef struct {
    bool active;
    uint64_t id;
    uint32_t creatorid;
    uint8_t af;
    uint8_t proto;
    uint8_t direction;
    uint8_t src_state;
    uint8_t dst_state;
    uint32_t rule_nr;
    char ifname[16];
    mb_pf_state_key_t key_orig; /* original packet sense */
    mb_pf_state_key_t key_wire; /* post-NAT/RDR wire sense */
    bool has_nat;               /* SNAT applied (src rewritten on OUT) */
    bool has_rdr;               /* RDR applied (dst rewritten on IN) */
    uint32_t orig_ip_be;
    uint16_t orig_port_host;
    uint32_t xlat_ip_be;
    uint16_t xlat_port_host;
    uint64_t creation_sec;
    uint64_t expire_sec;
    uint64_t packets[2];
    uint64_t bytes[2];
} pf_state_t;

typedef struct {
    bool active;
    char name[64];
    char anchor[64];
    uint32_t flags;
    size_t count;
    mb_pf_table_entry_t addrs[PF_MAX_TABLE_ADDRS];
    uint64_t match_cnt;
    uint64_t nomatch_cnt;
    uint64_t tzero;
} pf_table_t;

struct mb_pf_inst {
    mb_netstack_t *MB_NONNULL ns;
    mb_spinlock_t lock; /* MB_RANK_NET_STACK (31) - never nested inside ns->stack_lock */
    atomic_bool running;

    uint64_t since_sec MB_GUARDED_BY(lock);
    uint32_t debug MB_GUARDED_BY(lock);
    uint32_t hostid MB_GUARDED_BY(lock);
    uint32_t reass MB_GUARDED_BY(lock);
    uint32_t syncookies_mode MB_GUARDED_BY(lock);
    char status_ifname[16] MB_GUARDED_BY(lock);
    uint32_t timeouts[32] MB_GUARDED_BY(lock);
    uint32_t limits[16] MB_GUARDED_BY(lock);

    uint64_t cnt_match MB_GUARDED_BY(lock);
    uint64_t cnt_drops MB_GUARDED_BY(lock);
    uint64_t pcounters[8] MB_GUARDED_BY(lock);
    uint64_t bcounters[4] MB_GUARDED_BY(lock);
    uint64_t state_searches MB_GUARDED_BY(lock);
    uint64_t state_inserts MB_GUARDED_BY(lock);
    uint64_t state_removals MB_GUARDED_BY(lock);

    uint32_t next_ticket MB_GUARDED_BY(lock);
    uint64_t next_state_id MB_GUARDED_BY(lock);
    uint16_t next_nat_port MB_GUARDED_BY(lock);

    pf_ruleset_t *MB_NULLABLE active_rs[PF_NUM_RULESETS] MB_GUARDED_BY(lock);
    pf_ruleset_t *MB_NULLABLE staging_rs[PF_NUM_RULESETS] MB_GUARDED_BY(lock);

    uint32_t pool_ticket MB_GUARDED_BY(lock);
    size_t staging_pool_cnt MB_GUARDED_BY(lock);
    pf_pool_addr_t staging_pool[PF_MAX_POOL_ADDRS] MB_GUARDED_BY(lock);

    pf_state_t *MB_NULLABLE states MB_GUARDED_BY(lock); /* PF_MAX_STATES */
    pf_table_t *MB_NULLABLE tables MB_GUARDED_BY(lock); /* PF_MAX_TABLES */
};

static inline uint16_t pf_bswap16(uint16_t v) {
    return (uint16_t)((v << 8) | (v >> 8));
}

static size_t pf_action_to_rsnum(uint8_t action) {
    switch (action) {
    case MB_PF_SCRUB:
    case MB_PF_NOSCRUB:
        return 0U; /* PF_RULESET_SCRUB */
    case MB_PF_PASS:
    case MB_PF_DROP:
    case MB_PF_MATCH:
        return 1U; /* PF_RULESET_FILTER */
    case MB_PF_NAT:
    case MB_PF_NONAT:
        return 2U; /* PF_RULESET_NAT */
    case MB_PF_BINAT:
    case MB_PF_NOBINAT:
        return 3U; /* PF_RULESET_BINAT */
    case MB_PF_RDR:
    case MB_PF_NORDR:
        return 4U; /* PF_RULESET_RDR */
    default:
        return PF_NUM_RULESETS;
    }
}

/* ---------------- Lifecycle ---------------- */

mb_pf_inst_t *MB_NULLABLE mb_pf_create(mb_netstack_t *MB_NONNULL ns)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    mb_pf_inst_t *pf = (mb_pf_inst_t *)mb_kmalloc(sizeof(*pf), alignof(mb_pf_inst_t));
    if (pf == nullptr) {
        return nullptr;
    }
    memset(pf, 0, sizeof(*pf));
    pf->ns = ns;
    mb_spin_init_rank(&pf->lock, MB_RANK_NET_STACK);
    atomic_init(&pf->running, false);

    pf->states =
        (pf_state_t *)mb_kmalloc(PF_MAX_STATES * sizeof(pf_state_t), alignof(pf_state_t));
    pf->tables =
        (pf_table_t *)mb_kmalloc(PF_MAX_TABLES * sizeof(pf_table_t), alignof(pf_table_t));
    if (pf->states == nullptr || pf->tables == nullptr) {
        mb_pf_destroy(pf);
        return nullptr;
    }
    memset(pf->states, 0, PF_MAX_STATES * sizeof(pf_state_t));
    memset(pf->tables, 0, PF_MAX_TABLES * sizeof(pf_table_t));

    pf->next_ticket = 1U;
    pf->next_state_id = 1ULL;
    pf->next_nat_port = 50001U;
    pf->hostid = 0x6d627066U;
    pf->reass = 1U;
    pf->timeouts[0] = 120U;   /* TCP_FIRST_PACKET */
    pf->timeouts[1] = 30U;    /* TCP_OPENING */
    pf->timeouts[2] = 86400U; /* TCP_ESTABLISHED */
    pf->timeouts[3] = 900U;   /* TCP_CLOSING */
    pf->timeouts[4] = 45U;    /* TCP_FIN_WAIT */
    pf->timeouts[5] = 90U;    /* TCP_CLOSED */
    pf->timeouts[6] = 60U;    /* UDP_FIRST_PACKET */
    pf->timeouts[7] = 30U;    /* UDP_SINGLE */
    pf->timeouts[8] = 60U;    /* UDP_MULTIPLE */
    pf->timeouts[9] = 20U;    /* ICMP_FIRST_PACKET */
    pf->timeouts[10] = 10U;   /* ICMP_ERROR_REPLY */
    pf->timeouts[11] = 60U;   /* OTHER_FIRST_PACKET */
    pf->timeouts[12] = 30U;   /* OTHER_SINGLE */
    pf->timeouts[13] = 60U;   /* OTHER_MULTIPLE */
    pf->limits[0] = (uint32_t)PF_MAX_STATES;
    pf->limits[1] = 10000U;
    pf->limits[2] = 5000U;
    pf->limits[3] = (uint32_t)PF_MAX_TABLES;
    pf->limits[4] = (uint32_t)(PF_MAX_TABLES * PF_MAX_TABLE_ADDRS);

    for (size_t i = 0U; i < PF_NUM_RULESETS; i++) {
        pf->active_rs[i] =
            (pf_ruleset_t *)mb_kmalloc(sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
        if (pf->active_rs[i] != nullptr) {
            memset(pf->active_rs[i], 0, sizeof(pf_ruleset_t));
            pf->active_rs[i]->ticket = pf->next_ticket++;
        }
    }
    return pf;
}

void mb_pf_destroy(mb_pf_inst_t *MB_NULLABLE pf) MB_NO_THREAD_SAFETY_ANALYSIS {
    if (pf == nullptr) {
        return;
    }
    for (size_t i = 0U; i < PF_NUM_RULESETS; i++) {
        if (pf->active_rs[i] != nullptr) {
            mb_kfree(pf->active_rs[i], sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
            pf->active_rs[i] = nullptr;
        }
        if (pf->staging_rs[i] != nullptr) {
            mb_kfree(pf->staging_rs[i], sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
            pf->staging_rs[i] = nullptr;
        }
    }
    if (pf->states != nullptr) {
        mb_kfree(pf->states, PF_MAX_STATES * sizeof(pf_state_t), alignof(pf_state_t));
        pf->states = nullptr;
    }
    if (pf->tables != nullptr) {
        mb_kfree(pf->tables, PF_MAX_TABLES * sizeof(pf_table_t), alignof(pf_table_t));
        pf->tables = nullptr;
    }
    mb_kfree(pf, sizeof(*pf), alignof(mb_pf_inst_t));
}

bool mb_pf_is_running(mb_netstack_t *MB_NONNULL ns) {
    mb_pf_inst_t *pf = mb_netstack_pf(ns);
    return (pf != nullptr) && atomic_load_explicit(&pf->running, memory_order_acquire);
}

void mb_pf_timer_tick(mb_pf_inst_t *MB_NONNULL pf, uint64_t now_sec) MB_REQUIRES(!&pf->lock) {
    if (!atomic_load_explicit(&pf->running, memory_order_relaxed)) {
        return;
    }
    mb_spin_lock(&pf->lock);
    if (pf->states != nullptr) {
        for (size_t i = 0U; i < PF_MAX_STATES; i++) {
            if (pf->states[i].active && pf->states[i].expire_sec <= now_sec) {
                pf->states[i].active = false;
                pf->state_removals++;
            }
        }
    }
    mb_spin_unlock(&pf->lock);
}

/* ---------------- Table & Dynamic Interface Callbacks ---------------- */

typedef struct {
    mb_pf_inst_t *MB_NONNULL pf;
    mb_netstack_t *MB_NONNULL ns;
} pf_eval_ctx_t;

static bool pf_table_lookup_locked(void *MB_NULLABLE vctx, const char *MB_NONNULL tblname,
                                   uint8_t af, const uint8_t addr[MB_NONNULL static 16])
    MB_NO_THREAD_SAFETY_ANALYSIS {
    pf_eval_ctx_t *ctx = (pf_eval_ctx_t *)vctx;
    if (ctx == nullptr || ctx->pf->tables == nullptr) {
        return false;
    }
    for (size_t i = 0U; i < PF_MAX_TABLES; i++) {
        pf_table_t *t = &ctx->pf->tables[i];
        if (t->active && strcmp(t->name, tblname) == 0) {
            bool hit = mb_pf_table_match(t->addrs, t->count, af, addr);
            if (hit) {
                t->match_cnt++;
            } else {
                t->nomatch_cnt++;
            }
            return hit;
        }
    }
    return false;
}

static bool pf_dynif_lookup_cb(void *MB_NULLABLE vctx, const char *MB_NONNULL ifname, uint8_t af,
                               const uint8_t addr[MB_NONNULL static 16]) {
    (void)vctx;
    (void)ifname;
    (void)af;
    (void)addr;
    /* Evaluated outside pf->lock in hook if needed; fallback false inside lock. */
    return false;
}

static uint32_t pf_state_timeout_sec_locked(const mb_pf_inst_t *MB_NONNULL pf,
                                            const pf_state_t *MB_NONNULL st)
    MB_REQUIRES(&pf->lock) {
    if (st->proto == 6U) {
        if (st->src_state >= MB_PF_TCPS_TIME_WAIT) {
            return pf->timeouts[5];
        }
        if (st->src_state >= MB_PF_TCPS_FIN_WAIT_2) {
            return pf->timeouts[4];
        }
        if (st->src_state >= MB_PF_TCPS_CLOSING) {
            return pf->timeouts[3];
        }
        if (st->src_state >= MB_PF_TCPS_ESTABLISHED && st->dst_state >= MB_PF_TCPS_ESTABLISHED) {
            return pf->timeouts[2];
        }
        return pf->timeouts[1];
    }
    if (st->proto == 17U) {
        return (st->packets[1] > 0ULL) ? pf->timeouts[8] : pf->timeouts[7];
    }
    if (st->proto == 1U || st->proto == 58U) {
        return pf->timeouts[9];
    }
    return pf->timeouts[12];
}

/* ---------------- Packet Filter Hook (Data Plane) ---------------- */

bool mb_pf_hook_packet(mb_netstack_t *MB_NONNULL ns, uint8_t dir, const char *MB_NONNULL ifname,
                       uint8_t *MB_NONNULL pkt, size_t len, bool *MB_NULLABLE out_translated) {
    if (out_translated != nullptr) {
        *out_translated = false;
    }
    mb_pf_inst_t *pf = mb_netstack_pf(ns);
    if (pf == nullptr || !atomic_load_explicit(&pf->running, memory_order_acquire)) {
        return true;
    }
    mb_pf_pdesc_t pd = {};
    if (!mb_pf_parse_pkt(pkt, len, &pd)) {
        return true;
    }
    uint64_t now_sec = mb_net_now_ms() / 1000ULL;

    /* Snapshot primary IPv4 of this interface outside pf->lock (for dynamic NAT `(ifname)`). */
    uint32_t if_ip4_be = 0U;
    bool has_if_ip4 = mb_net_ifname_first_addr4(ns, ifname, &if_ip4_be);

    mb_pf_state_key_t key_fwd = {};
    mb_pf_state_key_t key_rev = {};
    mb_pf_make_state_key(&pd, false, &key_fwd);
    mb_pf_make_state_key(&pd, true, &key_rev);

    mb_spin_lock(&pf->lock);
    pf->state_searches++;

    /* 1. Check existing stateful connections (handles both forward & return NAT/RDR!). */
    if (pf->states != nullptr) {
        for (size_t i = 0U; i < PF_MAX_STATES; i++) {
            pf_state_t *st = &pf->states[i];
            if (!st->active) {
                continue;
            }
            if (st->expire_sec <= now_sec) {
                st->active = false;
                pf->state_removals++;
                continue;
            }
            if (strcmp(st->ifname, ifname) != 0) {
                continue;
            }
            bool match_orig_fwd = mb_pf_state_key_equal(&st->key_orig, &key_fwd);
            bool match_wire_rev = mb_pf_state_key_equal(&st->key_wire, &key_rev);
            bool match_orig_rev = mb_pf_state_key_equal(&st->key_orig, &key_rev);
            bool match_wire_fwd = mb_pf_state_key_equal(&st->key_wire, &key_fwd);

            if (match_orig_fwd || match_wire_rev || match_orig_rev || match_wire_fwd) {
                bool from_orig = match_orig_fwd || (match_wire_fwd && !st->has_nat && !st->has_rdr);
                if (st->proto == 6U) {
                    mb_pf_tcp_state_advance(&st->src_state, &st->dst_state, pd.tcp_flags,
                                            from_orig);
                }
                st->packets[from_orig ? 0U : 1U]++;
                st->bytes[from_orig ? 0U : 1U] += len;
                st->expire_sec = now_sec + (uint64_t)pf_state_timeout_sec_locked(pf, st);

                /* Apply NAT/RDR translation for this existing state. */
                if (pd.af == MB_PF_AF_INET) {
                    bool has_l4_port = (pd.proto == 6U || pd.proto == 17U);
                    if (st->has_nat) {
                        if (match_orig_fwd && dir == MB_PF_OUT) {
                            (void)mb_pf_rewrite_ipv4(pkt, len, true, st->xlat_ip_be,
                                                     has_l4_port && st->xlat_port_host != 0U,
                                                     st->xlat_port_host);
                            if (out_translated != nullptr) {
                                *out_translated = true;
                            }
                        } else if (match_wire_rev && dir == MB_PF_IN) {
                            (void)mb_pf_rewrite_ipv4(pkt, len, false, st->orig_ip_be,
                                                     has_l4_port && st->orig_port_host != 0U,
                                                     st->orig_port_host);
                            if (out_translated != nullptr) {
                                *out_translated = true;
                            }
                        }
                    } else if (st->has_rdr) {
                        if (match_orig_fwd && dir == MB_PF_IN) {
                            (void)mb_pf_rewrite_ipv4(pkt, len, false, st->xlat_ip_be,
                                                     has_l4_port && st->xlat_port_host != 0U,
                                                     st->xlat_port_host);
                            if (out_translated != nullptr) {
                                *out_translated = true;
                            }
                        } else if (match_wire_rev && dir == MB_PF_OUT) {
                            (void)mb_pf_rewrite_ipv4(pkt, len, true, st->orig_ip_be,
                                                     has_l4_port && st->orig_port_host != 0U,
                                                     st->orig_port_host);
                            if (out_translated != nullptr) {
                                *out_translated = true;
                            }
                        }
                    }
                }
                size_t af_i = (pd.af == MB_PF_AF_INET6) ? 1U : 0U;
                size_t d_i = (dir == MB_PF_OUT) ? 1U : 0U;
                pf->pcounters[af_i * 4U + d_i * 2U + 0U]++;
                pf->bcounters[af_i * 2U + d_i] += len;
                mb_spin_unlock(&pf->lock);
                return true;
            }
        }
    }

    pf_eval_ctx_t ectx = { .pf = pf, .ns = ns };
    bool did_nat = false;
    bool did_rdr = false;
    uint32_t orig_ip_be = 0U;
    uint16_t orig_port_host = 0U;
    uint32_t xlat_ip_be = 0U;
    uint16_t xlat_port_host = 0U;

    /* 2. Check RDR rules on inbound IPv4 packets. */
    if (dir == MB_PF_IN && pd.af == MB_PF_AF_INET && pf->active_rs[4] != nullptr) {
        pf_ruleset_t *rdr_rs = pf->active_rs[4];
        for (size_t i = 0U; i < rdr_rs->count; i++) {
            pf_rule_t *r = &rdr_rs->rules[i];
            if (!mb_pf_rule_match(&r->core, &pd, dir, ifname, pf_table_lookup_locked,
                                  pf_dynif_lookup_cb, &ectx)) {
                continue;
            }
            r->evaluations++;
            if (r->core.action == MB_PF_NORDR) {
                break;
            }
            if (r->core.action == MB_PF_RDR && r->has_pool_addr) {
                uint32_t target_ip = 0U;
                memcpy(&target_ip, r->pool_addr.addr, 4U);
                if (target_ip == 0U && has_if_ip4) {
                    target_ip = if_ip4_be;
                }
                if (target_ip != 0U) {
                    memcpy(&orig_ip_be, pd.dst, 4U);
                    orig_port_host = pd.dport;
                    xlat_ip_be = target_ip;
                    xlat_port_host = (r->rdr_proxy_port[0] != 0U) ? r->rdr_proxy_port[0] : pd.dport;
                    if (mb_pf_rewrite_ipv4(pkt, len, false, xlat_ip_be,
                                           r->rdr_proxy_port[0] != 0U, xlat_port_host)) {
                        did_rdr = true;
                        r->packets_in++;
                        r->bytes_in += len;
                        (void)mb_pf_parse_pkt(pkt, len, &pd);
                        if (out_translated != nullptr) {
                            *out_translated = true;
                        }
                    }
                }
                break;
            }
        }
    }

    /* 3. Check NAT rules on outbound IPv4 packets. */
    if (dir == MB_PF_OUT && pd.af == MB_PF_AF_INET && pf->active_rs[2] != nullptr) {
        pf_ruleset_t *nat_rs = pf->active_rs[2];
        for (size_t i = 0U; i < nat_rs->count; i++) {
            pf_rule_t *r = &nat_rs->rules[i];
            if (!mb_pf_rule_match(&r->core, &pd, dir, ifname, pf_table_lookup_locked,
                                  pf_dynif_lookup_cb, &ectx)) {
                continue;
            }
            r->evaluations++;
            if (r->core.action == MB_PF_NONAT) {
                break;
            }
            if (r->core.action == MB_PF_NAT) {
                uint32_t target_ip = 0U;
                if (r->has_pool_addr && r->pool_addr.addr_type != MB_PF_ADDR_DYNIFTL) {
                    memcpy(&target_ip, r->pool_addr.addr, 4U);
                }
                if (target_ip == 0U && has_if_ip4) {
                    target_ip = if_ip4_be;
                }
                if (target_ip != 0U) {
                    memcpy(&orig_ip_be, pd.src, 4U);
                    orig_port_host = pd.sport;
                    xlat_ip_be = target_ip;
                    bool rw_port = (pd.proto == 6U || pd.proto == 17U);
                    if (rw_port) {
                        xlat_port_host = pf->next_nat_port++;
                        if (pf->next_nat_port < 50001U) {
                            pf->next_nat_port = 50001U;
                        }
                    }
                    if (mb_pf_rewrite_ipv4(pkt, len, true, xlat_ip_be, rw_port, xlat_port_host)) {
                        did_nat = true;
                        r->packets_out++;
                        r->bytes_out += len;
                        (void)mb_pf_parse_pkt(pkt, len, &pd);
                        if (out_translated != nullptr) {
                            *out_translated = true;
                        }
                    }
                }
                break;
            }
        }
    }

    /* 4. Evaluate active FILTER ruleset (last-match-wins with quick short-circuit). */
    uint8_t action = MB_PF_PASS;
    int32_t matched_idx = -1;
    pf_ruleset_t *flt = pf->active_rs[1];
    if (flt != nullptr && flt->count > 0U) {
        for (size_t i = 0U; i < flt->count; i++) {
            pf_rule_t *r = &flt->rules[i];
            r->evaluations++;
            if (!mb_pf_rule_match(&r->core, &pd, dir, ifname, pf_table_lookup_locked,
                                  pf_dynif_lookup_cb, &ectx)) {
                continue;
            }
            if (r->core.action == MB_PF_PASS || r->core.action == MB_PF_DROP) {
                action = r->core.action;
                matched_idx = (int32_t)i;
                if (r->core.quick != 0U) {
                    break;
                }
            }
        }
    }

    bool keep_state = did_nat || did_rdr;
    uint32_t rule_nr = 0U;
    if (matched_idx >= 0 && flt != nullptr) {
        pf_rule_t *mr = &flt->rules[(size_t)matched_idx];
        rule_nr = mr->core.nr;
        if (dir == MB_PF_IN) {
            mr->packets_in++;
            mr->bytes_in += len;
        } else {
            mr->packets_out++;
            mr->bytes_out += len;
        }
        if (mr->core.keep_state != 0U) {
            keep_state = true;
        }
    }

    size_t af_i = (pd.af == MB_PF_AF_INET6) ? 1U : 0U;
    size_t d_i = (dir == MB_PF_OUT) ? 1U : 0U;
    if (action == MB_PF_PASS) {
        pf->cnt_match++;
        pf->pcounters[af_i * 4U + d_i * 2U + 0U]++;
        pf->bcounters[af_i * 2U + d_i] += len;

        /* 5. Create state entry for stateful pass / NAT / RDR. */
        if (keep_state && pf->states != nullptr) {
            size_t slot = PF_MAX_STATES;
            for (size_t i = 0U; i < PF_MAX_STATES; i++) {
                if (!pf->states[i].active) {
                    slot = i;
                    break;
                }
            }
            if (slot < PF_MAX_STATES) {
                pf_state_t *st = &pf->states[slot];
                memset(st, 0, sizeof(*st));
                st->active = true;
                st->id = pf->next_state_id++;
                st->creatorid = pf->hostid;
                st->af = pd.af;
                st->proto = pd.proto;
                st->direction = dir;
                st->rule_nr = rule_nr;
                size_t nl = strnlen(ifname, sizeof(st->ifname) - 1U);
                memcpy(st->ifname, ifname, nl + 1U);
                st->key_orig = key_fwd;
                mb_pf_make_state_key(&pd, false, &st->key_wire);
                st->has_nat = did_nat;
                st->has_rdr = did_rdr;
                st->orig_ip_be = orig_ip_be;
                st->orig_port_host = orig_port_host;
                st->xlat_ip_be = xlat_ip_be;
                st->xlat_port_host = xlat_port_host;
                if (pd.proto == 6U) {
                    mb_pf_tcp_state_advance(&st->src_state, &st->dst_state, pd.tcp_flags, true);
                }
                st->creation_sec = now_sec;
                st->expire_sec = now_sec + (uint64_t)pf_state_timeout_sec_locked(pf, st);
                st->packets[0] = 1ULL;
                st->bytes[0] = len;
                pf->state_inserts++;
                if (matched_idx >= 0 && flt != nullptr) {
                    flt->rules[(size_t)matched_idx].states_cur++;
                    flt->rules[(size_t)matched_idx].states_tot++;
                }
            }
        }
    } else {
        pf->cnt_drops++;
        pf->pcounters[af_i * 4U + d_i * 2U + 1U]++;
    }

    mb_spin_unlock(&pf->lock);
    return action == MB_PF_PASS;
}

/* ---------------- Generic Netlink ("pfctl") Wire Helpers ---------------- */

typedef struct {
    uint8_t *MB_NONNULL buf;
    size_t cap;
    size_t off;
} nl_buf_t;

static inline size_t nla_align4(size_t n) {
    return (n + 3U) & ~3U;
}

static bool nl_put_raw(nl_buf_t *MB_NONNULL nb, uint16_t type, const void *MB_NULLABLE data,
                       size_t len) {
    size_t aligned = nla_align4(4U + len);
    if (nb->off + aligned > nb->cap) {
        return false;
    }
    uint16_t nlen = (uint16_t)(4U + len);
    memset(nb->buf + nb->off, 0, aligned);
    memcpy(nb->buf + nb->off, &nlen, 2U);
    memcpy(nb->buf + nb->off + 2U, &type, 2U);
    if (len > 0U && data != nullptr) {
        memcpy(nb->buf + nb->off + 4U, data, len);
    }
    nb->off += aligned;
    return true;
}

static bool nl_put_u8(nl_buf_t *MB_NONNULL nb, uint16_t type, uint8_t v) {
    return nl_put_raw(nb, type, &v, 1U);
}

static bool nl_put_u16(nl_buf_t *MB_NONNULL nb, uint16_t type, uint16_t v) {
    return nl_put_raw(nb, type, &v, 2U);
}

static bool nl_put_u32(nl_buf_t *MB_NONNULL nb, uint16_t type, uint32_t v) {
    return nl_put_raw(nb, type, &v, 4U);
}

static bool nl_put_u64(nl_buf_t *MB_NONNULL nb, uint16_t type, uint64_t v) {
    return nl_put_raw(nb, type, &v, 8U);
}

static bool nl_put_str(nl_buf_t *MB_NONNULL nb, uint16_t type, const char *MB_NONNULL s) {
    return nl_put_raw(nb, type, s, strlen(s) + 1U);
}

static size_t nl_nest_begin(nl_buf_t *MB_NONNULL nb, uint16_t type) {
    if (nb->off + 4U > nb->cap) {
        return 0U;
    }
    size_t start = nb->off;
    uint16_t ntype = (uint16_t)(type | PF_NLA_F_NESTED);
    uint16_t nlen = 4U;
    memcpy(nb->buf + start, &nlen, 2U);
    memcpy(nb->buf + start + 2U, &ntype, 2U);
    nb->off += 4U;
    return start;
}

static void nl_nest_end(nl_buf_t *MB_NONNULL nb, size_t start) {
    if (start == 0U || start > nb->off) {
        return;
    }
    uint16_t nlen = (uint16_t)(nb->off - start);
    memcpy(nb->buf + start, &nlen, 2U);
}

static void nl_begin_genl(nl_buf_t *MB_NONNULL nb, uint16_t family_id, uint16_t flags,
                          uint32_t seq, uint32_t pid, uint8_t cmd) {
    memset(nb->buf, 0, 20U);
    memcpy(nb->buf + 4U, &family_id, 2U);
    memcpy(nb->buf + 6U, &flags, 2U);
    memcpy(nb->buf + 8U, &seq, 4U);
    memcpy(nb->buf + 12U, &pid, 4U);
    nb->buf[16] = cmd;
    nb->buf[17] = 1U; /* genl version */
    nb->off = 20U;
}

static void nl_finish_and_send(nl_buf_t *MB_NONNULL nb, mb_pf_nl_reply_fn_t MB_NONNULL reply_fn,
                               void *MB_NONNULL reply_ctx) {
    uint32_t tot = (uint32_t)nb->off;
    memcpy(nb->buf, &tot, 4U);
    reply_fn(reply_ctx, nb->buf, nb->off);
}

static void nl_send_ack(uint32_t seq, uint32_t pid, int32_t err_pos,
                        const uint8_t *MB_NONNULL orig_hdr,
                        mb_pf_nl_reply_fn_t MB_NONNULL reply_fn, void *MB_NONNULL reply_ctx) {
    uint8_t msg[36] = {};
    uint32_t len = 36U;
    uint16_t type = 2U;    /* NLMSG_ERROR */
    uint16_t flags = 0x0100U; /* NLM_F_CAPPED */
    int32_t nl_err = err_pos; /* FreeBSD snl_errmsg_parser reads positive errno */
    memcpy(msg + 0U, &len, 4U);
    memcpy(msg + 4U, &type, 2U);
    memcpy(msg + 6U, &flags, 2U);
    memcpy(msg + 8U, &seq, 4U);
    memcpy(msg + 12U, &pid, 4U);
    memcpy(msg + 16U, &nl_err, 4U);
    memcpy(msg + 20U, orig_hdr, 16U);
    reply_fn(reply_ctx, msg, sizeof(msg));
}

static void nl_send_done_msg(uint32_t seq, uint32_t pid, mb_pf_nl_reply_fn_t MB_NONNULL reply_fn,
                             void *MB_NONNULL reply_ctx) {
    uint8_t msg[20] = {};
    uint32_t len = 20U;
    uint16_t type = 3U; /* NLMSG_DONE */
    uint16_t flags = 2U; /* NLM_F_MULTI */
    memcpy(msg + 0U, &len, 4U);
    memcpy(msg + 4U, &type, 2U);
    memcpy(msg + 6U, &flags, 2U);
    memcpy(msg + 8U, &seq, 4U);
    memcpy(msg + 12U, &pid, 4U);
    reply_fn(reply_ctx, msg, sizeof(msg));
}

/* ---------------- Generic Netlink Attribute Parsers ---------------- */

static void nla_copy_str(const uint8_t *MB_NONNULL val, size_t vlen, char *MB_NONNULL dst,
                         size_t cap) {
    if (cap == 0U) {
        return;
    }
    size_t n = (vlen < cap - 1U) ? vlen : (cap - 1U);
    memcpy(dst, val, n);
    dst[n] = '\0';
}

static uint32_t nla_u32(const uint8_t *MB_NONNULL val, size_t vlen) {
    uint32_t v = 0U;
    if (vlen >= 4U) {
        memcpy(&v, val, 4U);
    }
    return v;
}

static uint16_t nla_u16(const uint8_t *MB_NONNULL val, size_t vlen) {
    uint16_t v = 0U;
    if (vlen >= 2U) {
        memcpy(&v, val, 2U);
    }
    return v;
}

static uint8_t nla_u8(const uint8_t *MB_NONNULL val, size_t vlen) {
    return (vlen >= 1U) ? val[0] : 0U;
}

static void parse_addr_wrap(const uint8_t *MB_NONNULL data, size_t len, uint8_t *MB_NONNULL out_type,
                            uint8_t out_addr[MB_NONNULL static 16],
                            uint8_t out_mask[MB_NONNULL static 16], char *MB_NONNULL out_ifname,
                            size_t if_cap, char *MB_NONNULL out_tblname, size_t tbl_cap) {
    size_t off = 0U;
    while (off + 4U <= len) {
        uint16_t alen = 0U, atype = 0U;
        memcpy(&alen, data + off, 2U);
        memcpy(&atype, data + off + 2U, 2U);
        if (alen < 4U || off + alen > len) {
            break;
        }
        uint16_t t = (uint16_t)(atype & PF_NLA_TYPE_MASK);
        const uint8_t *v = data + off + 4U;
        size_t vl = (size_t)alen - 4U;
        switch (t) {
        case 1U: /* PF_AT_ADDR */
            if (vl >= 16U) {
                memcpy(out_addr, v, 16U);
            } else if (vl >= 4U) {
                memcpy(out_addr, v, 4U);
            }
            break;
        case 2U: /* PF_AT_MASK */
            if (vl >= 16U) {
                memcpy(out_mask, v, 16U);
            } else if (vl >= 4U) {
                memcpy(out_mask, v, 4U);
            }
            break;
        case 3U: /* PF_AT_IFNAME */
            nla_copy_str(v, vl, out_ifname, if_cap);
            break;
        case 4U: /* PF_AT_TABLENAME */
            nla_copy_str(v, vl, out_tblname, tbl_cap);
            break;
        case 5U: /* PF_AT_TYPE */
            *out_type = nla_u8(v, vl);
            break;
        default:
            break;
        }
        off += nla_align4(alen);
    }
}

static void parse_rule_addr(const uint8_t *MB_NONNULL data, size_t len,
                            mb_pf_addr_spec_t *MB_NONNULL spec, uint16_t raw_port[static 2]) {
    size_t off = 0U;
    while (off + 4U <= len) {
        uint16_t alen = 0U, atype = 0U;
        memcpy(&alen, data + off, 2U);
        memcpy(&atype, data + off + 2U, 2U);
        if (alen < 4U || off + alen > len) {
            break;
        }
        uint16_t t = (uint16_t)(atype & PF_NLA_TYPE_MASK);
        const uint8_t *v = data + off + 4U;
        size_t vl = (size_t)alen - 4U;
        switch (t) {
        case 1U: /* PF_RAT_ADDR */
            parse_addr_wrap(v, vl, &spec->addr_type, spec->addr, spec->mask, spec->ifname,
                            sizeof(spec->ifname), spec->tblname, sizeof(spec->tblname));
            break;
        case 2U: /* PF_RAT_SRC_PORT (port[0], wire order) */
            raw_port[0] = nla_u16(v, vl);
            spec->port[0] = pf_bswap16(raw_port[0]);
            break;
        case 3U: /* PF_RAT_DST_PORT (port[1], wire order) */
            raw_port[1] = nla_u16(v, vl);
            spec->port[1] = pf_bswap16(raw_port[1]);
            break;
        case 4U: /* PF_RAT_NEG */
            spec->neg = nla_u8(v, vl);
            break;
        case 5U: /* PF_RAT_OP */
            spec->port_op = nla_u8(v, vl);
            break;
        default:
            break;
        }
        off += nla_align4(alen);
    }
}

static void parse_pool_addr_nested(const uint8_t *MB_NONNULL sub, size_t slen,
                                   pf_pool_addr_t *MB_NONNULL pa) {
    size_t soff = 0U;
    while (soff + 4U <= slen) {
        uint16_t sl = 0U, st = 0U;
        memcpy(&sl, sub + soff, 2U);
        memcpy(&st, sub + soff + 2U, 2U);
        if (sl < 4U || soff + sl > slen) {
            break;
        }
        uint16_t snt = (uint16_t)(st & PF_NLA_TYPE_MASK);
        if (snt == 1U /* PF_PA_ADDR */) {
            parse_addr_wrap(sub + soff + 4U, (size_t)sl - 4U, &pa->addr_type, pa->addr, pa->mask,
                            pa->ifname, sizeof(pa->ifname), pa->tblname, sizeof(pa->tblname));
        } else if (snt == 2U /* PF_PA_IFNAME */) {
            nla_copy_str(sub + soff + 4U, (size_t)sl - 4U, pa->ifname, sizeof(pa->ifname));
        } else if (snt == 3U /* PF_PA_AF */) {
            pa->af = nla_u8(sub + soff + 4U, (size_t)sl - 4U);
        }
        soff += nla_align4(sl);
    }
}

static void parse_rpool(const uint8_t *MB_NONNULL data, size_t len, uint16_t proxy_port[static 2],
                        pf_rule_t *MB_NONNULL out) {
    size_t off = 0U;
    while (off + 4U <= len) {
        uint16_t alen = 0U, atype = 0U;
        memcpy(&alen, data + off, 2U);
        memcpy(&atype, data + off + 2U, 2U);
        if (alen < 4U || off + alen > len) {
            break;
        }
        uint16_t t = (uint16_t)(atype & PF_NLA_TYPE_MASK);
        const uint8_t *v = data + off + 4U;
        size_t vl = (size_t)alen - 4U;
        if (t == 4U /* PF_PT_PROXY_SRC_PORT */) {
            proxy_port[0] = nla_u16(v, vl);
        } else if (t == 5U /* PF_PT_PROXY_DST_PORT */) {
            proxy_port[1] = nla_u16(v, vl);
        } else if (t == 8U /* PF_PT_ADDR */) {
            parse_pool_addr_nested(v, vl, &out->pool_addr);
            out->has_pool_addr = true;
        }
        off += nla_align4(alen);
    }
}

static void parse_rule_nested(const uint8_t *MB_NONNULL data, size_t len,
                              pf_rule_t *MB_NONNULL out) {
    size_t off = 0U;
    while (off + 4U <= len) {
        uint16_t alen = 0U, atype = 0U;
        memcpy(&alen, data + off, 2U);
        memcpy(&atype, data + off + 2U, 2U);
        if (alen < 4U || off + alen > len) {
            break;
        }
        uint16_t t = (uint16_t)(atype & PF_NLA_TYPE_MASK);
        const uint8_t *v = data + off + 4U;
        size_t vl = (size_t)alen - 4U;
        switch (t) {
        case 1U: /* PF_RT_SRC */
            parse_rule_addr(v, vl, &out->core.src, out->raw_src_port);
            break;
        case 2U: /* PF_RT_DST */
            parse_rule_addr(v, vl, &out->core.dst, out->raw_dst_port);
            break;
        case 5U: /* PF_RT_IFNAME */
            nla_copy_str(v, vl, out->core.ifname, sizeof(out->core.ifname));
            break;
        case 11U: /* PF_RT_RPOOL_RDR */
            parse_rpool(v, vl, out->rdr_proxy_port, out);
            break;
        case 75U: /* PF_RT_RPOOL_NAT */
            parse_rpool(v, vl, out->nat_proxy_port, out);
            break;
        case 33U: /* PF_RT_RULE_FLAG */
            out->core.rule_flag = nla_u32(v, vl);
            break;
        case 34U: /* PF_RT_ACTION */
            out->core.action = nla_u8(v, vl);
            break;
        case 35U: /* PF_RT_DIRECTION */
            out->core.direction = nla_u8(v, vl);
            break;
        case 36U: /* PF_RT_LOG */
            out->core.log = nla_u8(v, vl);
            break;
        case 38U: /* PF_RT_QUICK */
            out->core.quick = nla_u8(v, vl);
            break;
        case 39U: /* PF_RT_IF_NOT */
            out->core.ifnot = nla_u8(v, vl);
            break;
        case 41U: /* PF_RT_NATPASS */
            out->natpass = nla_u8(v, vl);
            break;
        case 42U: /* PF_RT_KEEP_STATE */
            out->core.keep_state = nla_u8(v, vl);
            break;
        case 43U: /* PF_RT_AF */
            out->core.af = nla_u8(v, vl);
            break;
        case 76U: /* PF_RT_NAF */
            out->naf = nla_u8(v, vl);
            break;
        case 44U: /* PF_RT_PROTO */
            out->core.proto = nla_u8(v, vl);
            break;
        case 45U: /* PF_RT_TYPE */
            out->core.icmp_type = nla_u8(v, vl);
            break;
        case 46U: /* PF_RT_CODE */
            out->core.icmp_code = nla_u8(v, vl);
            break;
        case 84U: /* PF_RT_TYPE_2 */
            out->core.icmp_type = (uint8_t)nla_u16(v, vl);
            break;
        case 85U: /* PF_RT_CODE_2 */
            out->core.icmp_code = (uint8_t)nla_u16(v, vl);
            break;
        case 47U: /* PF_RT_FLAGS */
            out->core.flags = nla_u8(v, vl);
            break;
        case 48U: /* PF_RT_FLAGSET */
            out->core.flagset = nla_u8(v, vl);
            break;
        default:
            break;
        }
        off += nla_align4(alen);
    }
}

static void parse_table_nested(const uint8_t *MB_NONNULL data, size_t len,
                               char *MB_NONNULL out_name, size_t name_cap,
                               char *MB_NONNULL out_anchor, size_t anchor_cap,
                               uint32_t *MB_NONNULL out_flags) {
    size_t off = 0U;
    while (off + 4U <= len) {
        uint16_t alen = 0U, atype = 0U;
        memcpy(&alen, data + off, 2U);
        memcpy(&atype, data + off + 2U, 2U);
        if (alen < 4U || off + alen > len) {
            break;
        }
        uint16_t t = (uint16_t)(atype & PF_NLA_TYPE_MASK);
        const uint8_t *v = data + off + 4U;
        size_t vl = (size_t)alen - 4U;
        if (t == 1U /* PF_T_ANCHOR */) {
            nla_copy_str(v, vl, out_anchor, anchor_cap);
        } else if (t == 2U /* PF_T_NAME */) {
            nla_copy_str(v, vl, out_name, name_cap);
        } else if (t == 3U /* PF_T_TABLE_FLAGS */) {
            *out_flags = nla_u32(v, vl);
        }
        off += nla_align4(alen);
    }
}

static void parse_pfr_addr_nested(const uint8_t *MB_NONNULL data, size_t len,
                                  mb_pf_table_entry_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    size_t off = 0U;
    while (off + 4U <= len) {
        uint16_t alen = 0U, atype = 0U;
        memcpy(&alen, data + off, 2U);
        memcpy(&atype, data + off + 2U, 2U);
        if (alen < 4U || off + alen > len) {
            break;
        }
        uint16_t t = (uint16_t)(atype & PF_NLA_TYPE_MASK);
        const uint8_t *v = data + off + 4U;
        size_t vl = (size_t)alen - 4U;
        if (t == 1U /* PFR_A_AF */) {
            out->af = (vl >= 4U) ? (uint8_t)nla_u32(v, vl) : nla_u8(v, vl);
        } else if (t == 2U /* PFR_A_NET */) {
            out->prefix_len = nla_u8(v, vl);
        } else if (t == 3U /* PFR_A_NOT */) {
            out->neg = nla_u8(v, vl);
        } else if (t == 4U /* PFR_A_ADDR */) {
            if (vl >= 16U) {
                memcpy(out->addr, v, 16U);
            } else if (vl >= 4U) {
                memcpy(out->addr, v, 4U);
            }
        }
        off += nla_align4(alen);
    }
}

/* ---------------- Generic Netlink Reply Encoders ---------------- */

static void nl_put_addr_wrap(nl_buf_t *MB_NONNULL nb, uint16_t attr, uint8_t type,
                             const uint8_t addr[MB_NONNULL static 16],
                             const uint8_t mask[MB_NONNULL static 16],
                             const char *MB_NONNULL ifname, const char *MB_NONNULL tblname) {
    /*
     * FreeBSD struct pf_addr_wrap stores addr/mask, ifname, and tblname in a
     * union (`v`); emit only the active union member so libpfctl does not
     * overwrite `v.a.addr` with an empty NUL string.
     */
    size_t st = nl_nest_begin(nb, attr);
    if (type == MB_PF_ADDR_DYNIFTL) {
        nl_put_str(nb, 3U /* PF_AT_IFNAME */, ifname);
        nl_put_raw(nb, 2U /* PF_AT_MASK */, mask, 16U);
    } else if (type == MB_PF_ADDR_TABLE) {
        nl_put_str(nb, 4U /* PF_AT_TABLENAME */, tblname);
    } else {
        nl_put_raw(nb, 1U /* PF_AT_ADDR */, addr, 16U);
        nl_put_raw(nb, 2U /* PF_AT_MASK */, mask, 16U);
    }
    nl_put_u8(nb, 5U /* PF_AT_TYPE */, type);
    nl_put_u8(nb, 6U /* PF_AT_IFLAGS */, 0U);
    nl_put_u32(nb, 7U /* PF_AT_TBLCNT */, 0U);
    nl_put_u32(nb, 8U /* PF_AT_DYNCNT */, 0U);
    nl_nest_end(nb, st);
}

static void nl_put_rule_addr(nl_buf_t *MB_NONNULL nb, uint16_t attr,
                             const mb_pf_addr_spec_t *MB_NONNULL spec,
                             const uint16_t raw_port[static 2]) {
    size_t st = nl_nest_begin(nb, attr);
    nl_put_addr_wrap(nb, 1U /* PF_RAT_ADDR */, spec->addr_type, spec->addr, spec->mask,
                     spec->ifname, spec->tblname);
    nl_put_u16(nb, 2U /* PF_RAT_SRC_PORT */, raw_port[0]);
    nl_put_u16(nb, 3U /* PF_RAT_DST_PORT */, raw_port[1]);
    nl_put_u8(nb, 4U /* PF_RAT_NEG */, spec->neg);
    nl_put_u8(nb, 5U /* PF_RAT_OP */, spec->port_op);
    nl_nest_end(nb, st);
}

static void nl_put_rpool(nl_buf_t *MB_NONNULL nb, uint16_t attr, const uint16_t proxy_port[static 2],
                         const pf_pool_addr_t *MB_NULLABLE pa) {
    size_t st = nl_nest_begin(nb, attr);
    uint8_t zero16[16] = {};
    nl_put_raw(nb, 1U /* PF_PT_KEY */, zero16, 16U);
    nl_put_raw(nb, 2U /* PF_PT_COUNTER */, zero16, 16U);
    nl_put_u32(nb, 3U /* PF_PT_TBLIDX */, 0U);
    nl_put_u16(nb, 4U /* PF_PT_PROXY_SRC_PORT */, proxy_port[0]);
    nl_put_u16(nb, 5U /* PF_PT_PROXY_DST_PORT */, proxy_port[1]);
    nl_put_u8(nb, 6U /* PF_PT_OPTS */, 0U);
    if (pa != nullptr) {
        size_t pst = nl_nest_begin(nb, 8U /* PF_PT_ADDR */);
        nl_put_addr_wrap(nb, 1U /* PF_PA_ADDR */, pa->addr_type, pa->addr, pa->mask, pa->ifname,
                         pa->tblname);
        nl_put_str(nb, 2U /* PF_PA_IFNAME */, pa->ifname);
        nl_put_u8(nb, 3U /* PF_PA_AF */, pa->af);
        nl_nest_end(nb, pst);
    }
    nl_nest_end(nb, st);
}

static void nl_put_rule_fields(nl_buf_t *MB_NONNULL nb, const pf_rule_t *MB_NONNULL r) {
    nl_put_rule_addr(nb, 1U /* PF_RT_SRC */, &r->core.src, r->raw_src_port);
    nl_put_rule_addr(nb, 2U /* PF_RT_DST */, &r->core.dst, r->raw_dst_port);
    nl_put_u32(nb, 3U /* PF_RT_RIDENTIFIER */, 0U);
    nl_put_str(nb, 5U /* PF_RT_IFNAME */, r->core.ifname);
    nl_put_str(nb, 6U /* PF_RT_QNAME */, "");
    nl_put_str(nb, 7U /* PF_RT_PQNAME */, "");
    nl_put_str(nb, 8U /* PF_RT_TAGNAME */, "");
    nl_put_str(nb, 9U /* PF_RT_MATCH_TAGNAME */, "");
    nl_put_str(nb, 10U /* PF_RT_OVERLOAD_TBLNAME */, "");
    bool is_nat = (r->core.action == MB_PF_NAT || r->core.action == MB_PF_BINAT);
    bool is_rdr = (r->core.action == MB_PF_RDR);
    nl_put_rpool(nb, 11U /* PF_RT_RPOOL_RDR */, r->rdr_proxy_port,
                 (r->has_pool_addr && (is_rdr || is_nat)) ? &r->pool_addr : nullptr);
    nl_put_rpool(nb, 75U /* PF_RT_RPOOL_NAT */, r->nat_proxy_port,
                 (r->has_pool_addr && is_nat) ? &r->pool_addr : nullptr);
    uint16_t zp[2] = {};
    nl_put_rpool(nb, 77U /* PF_RT_RPOOL_RT */, zp, nullptr);
    nl_put_u32(nb, 23U /* PF_RT_NR */, r->core.nr);
    nl_put_u32(nb, 33U /* PF_RT_RULE_FLAG */, r->core.rule_flag);
    nl_put_u8(nb, 34U /* PF_RT_ACTION */, r->core.action);
    nl_put_u8(nb, 35U /* PF_RT_DIRECTION */, r->core.direction);
    nl_put_u8(nb, 36U /* PF_RT_LOG */, r->core.log);
    nl_put_u8(nb, 38U /* PF_RT_QUICK */, r->core.quick);
    nl_put_u8(nb, 39U /* PF_RT_IF_NOT */, r->core.ifnot);
    nl_put_u8(nb, 41U /* PF_RT_NATPASS */, r->natpass);
    nl_put_u8(nb, 42U /* PF_RT_KEEP_STATE */, r->core.keep_state);
    nl_put_u8(nb, 43U /* PF_RT_AF */, r->core.af);
    nl_put_u8(nb, 76U /* PF_RT_NAF */, r->naf);
    nl_put_u8(nb, 44U /* PF_RT_PROTO */, r->core.proto);
    nl_put_u8(nb, 45U /* PF_RT_TYPE */, r->core.icmp_type);
    nl_put_u8(nb, 46U /* PF_RT_CODE */, r->core.icmp_code);
    nl_put_u16(nb, 84U /* PF_RT_TYPE_2 */, r->core.icmp_type);
    nl_put_u16(nb, 85U /* PF_RT_CODE_2 */, r->core.icmp_code);
    nl_put_u8(nb, 47U /* PF_RT_FLAGS */, r->core.flags);
    nl_put_u8(nb, 48U /* PF_RT_FLAGSET */, r->core.flagset);
    nl_put_u64(nb, 63U /* PF_RT_PACKETS_IN */, r->packets_in);
    nl_put_u64(nb, 64U /* PF_RT_PACKETS_OUT */, r->packets_out);
    nl_put_u64(nb, 65U /* PF_RT_BYTES_IN */, r->bytes_in);
    nl_put_u64(nb, 66U /* PF_RT_BYTES_OUT */, r->bytes_out);
    nl_put_u64(nb, 67U /* PF_RT_EVALUATIONS */, r->evaluations);
    nl_put_u64(nb, 69U /* PF_RT_STATES_CUR */, r->states_cur);
    nl_put_u64(nb, 70U /* PF_RT_STATES_TOTAL */, r->states_tot);
    nl_put_str(nb, 72U /* PF_RT_ANCHOR_CALL */, "");
    nl_put_str(nb, 73U /* PF_RT_RCV_IFNAME */, "");
}

static void nl_put_pfr_addr(nl_buf_t *MB_NONNULL nb, uint16_t attr,
                            const mb_pf_table_entry_t *MB_NONNULL e, uint8_t fback) {
    size_t st = nl_nest_begin(nb, attr);
    nl_put_u32(nb, 1U /* PFR_A_AF */, (uint32_t)e->af);
    nl_put_u8(nb, 2U /* PFR_A_NET */, e->prefix_len);
    nl_put_u8(nb, 3U /* PFR_A_NOT */, e->neg);
    nl_put_raw(nb, 4U /* PFR_A_ADDR */, e->addr, 16U);
    nl_put_u8(nb, 5U /* PFR_A_FBACK */, fback);
    nl_nest_end(nb, st);
}

static void nl_put_state_key(nl_buf_t *MB_NONNULL nb, uint16_t attr,
                             const mb_pf_state_key_t *MB_NONNULL k) {
    size_t st = nl_nest_begin(nb, attr);
    nl_put_raw(nb, 1U /* PF_STK_ADDR0 */, k->addr[0], 16U);
    nl_put_raw(nb, 2U /* PF_STK_ADDR1 */, k->addr[1], 16U);
    nl_put_u16(nb, 3U /* PF_STK_PORT0 */, pf_bswap16(k->port[0]));
    nl_put_u16(nb, 4U /* PF_STK_PORT1 */, pf_bswap16(k->port[1]));
    nl_put_u8(nb, 5U /* PF_STK_AF */, k->af);
    nl_put_u16(nb, 6U /* PF_STK_PROTO */, (uint16_t)k->proto);
    nl_nest_end(nb, st);
}

static void nl_put_state_peer(nl_buf_t *MB_NONNULL nb, uint16_t attr, uint8_t state_val) {
    size_t st = nl_nest_begin(nb, attr);
    nl_put_u16(nb, 1U /* PF_STP_PFSS_FLAGS */, 0U);
    nl_put_u8(nb, 2U /* PF_STP_PFSS_TTL */, 64U);
    nl_put_u8(nb, 10U /* PF_STP_STATE */, state_val);
    nl_nest_end(nb, st);
}

static void nl_put_counter_list(nl_buf_t *MB_NONNULL nb, uint16_t attr,
                                const char *const *MB_NONNULL names,
                                const uint64_t *MB_NONNULL vals, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        size_t st = nl_nest_begin(nb, attr);
        nl_put_u32(nb, 3U /* PF_C_ID */, (uint32_t)i);
        nl_put_str(nb, 2U /* PF_C_NAME */, names[i]);
        nl_put_u64(nb, 1U /* PF_C_COUNTER */, vals[i]);
        nl_nest_end(nb, st);
    }
}

/* ---------------- Table Helpers ---------------- */

static pf_table_t *MB_NULLABLE pf_find_or_create_table_locked(mb_pf_inst_t *MB_NONNULL pf,
                                                              const char *MB_NONNULL name,
                                                              const char *MB_NONNULL anchor,
                                                              uint32_t flags, bool create)
    MB_REQUIRES(&pf->lock) {
    if (pf->tables == nullptr || name[0] == '\0') {
        return nullptr;
    }
    size_t free_slot = PF_MAX_TABLES;
    for (size_t i = 0U; i < PF_MAX_TABLES; i++) {
        if (pf->tables[i].active) {
            if (strcmp(pf->tables[i].name, name) == 0) {
                return &pf->tables[i];
            }
        } else if (free_slot == PF_MAX_TABLES) {
            free_slot = i;
        }
    }
    if (!create || free_slot >= PF_MAX_TABLES) {
        return nullptr;
    }
    pf_table_t *t = &pf->tables[free_slot];
    memset(t, 0, sizeof(*t));
    t->active = true;
    t->flags = flags;
    t->tzero = mb_net_now_ms() / 1000ULL;
    nla_copy_str((const uint8_t *)name, strlen(name), t->name, sizeof(t->name));
    nla_copy_str((const uint8_t *)anchor, strlen(anchor), t->anchor, sizeof(t->anchor));
    return t;
}

static bool pf_table_addr_equal(const mb_pf_table_entry_t *MB_NONNULL a,
                                const mb_pf_table_entry_t *MB_NONNULL b) {
    if (a->af != b->af || a->prefix_len != b->prefix_len) {
        return false;
    }
    size_t nb = (a->af == MB_PF_AF_INET6) ? 16U : 4U;
    return memcmp(a->addr, b->addr, nb) == 0;
}

/* ---------------- Generic Netlink ("pfctl") Command Dispatcher ---------------- */

void mb_pf_nl_handle(mb_netstack_t *MB_NONNULL ns, const uint8_t *MB_NONNULL req, size_t len,
                     mb_pf_nl_reply_fn_t MB_NONNULL reply_fn, void *MB_NONNULL reply_ctx) {
    if (len < 20U) {
        return;
    }
    uint32_t seq = 0U;
    uint32_t pid = 0U;
    uint16_t flags = 0U;
    memcpy(&flags, req + 6U, 2U);
    memcpy(&seq, req + 8U, 4U);
    memcpy(&pid, req + 12U, 4U);
    uint8_t cmd = req[16];
    const uint8_t *attrs = req + 20U;
    size_t alen_tot = len - 20U;

    mb_pf_inst_t *pf = mb_netstack_pf(ns);
    if (pf == nullptr) {
        nl_send_ack(seq, pid, (int32_t)MB_ENXIO.code, req, reply_fn, reply_ctx);
        return;
    }

    uint8_t *rbuf = (uint8_t *)mb_kmalloc(4096U, 16U);
    if (rbuf == nullptr) {
        nl_send_ack(seq, pid, (int32_t)MB_ENOMEM.code, req, reply_fn, reply_ctx);
        return;
    }
    nl_buf_t nb = { .buf = rbuf, .cap = 4096U, .off = 0U };
    int32_t err = 0;
    bool sent_done = false;
    uint64_t now_sec = mb_net_now_ms() / 1000ULL;

    switch (cmd) {
    case CMD_START:
        mb_spin_lock(&pf->lock);
        if (atomic_load_explicit(&pf->running, memory_order_relaxed)) {
            err = (int32_t)MB_EEXIST.code;
        } else {
            atomic_store_explicit(&pf->running, true, memory_order_release);
            pf->since_sec = now_sec;
        }
        mb_spin_unlock(&pf->lock);
        break;

    case CMD_STOP:
        mb_spin_lock(&pf->lock);
        if (!atomic_load_explicit(&pf->running, memory_order_relaxed)) {
            err = (int32_t)MB_ENOENT.code;
        } else {
            atomic_store_explicit(&pf->running, false, memory_order_release);
        }
        mb_spin_unlock(&pf->lock);
        break;

    case CMD_CLEAR_STATUS:
        mb_spin_lock(&pf->lock);
        pf->cnt_match = 0ULL;
        pf->cnt_drops = 0ULL;
        memset(pf->pcounters, 0, sizeof(pf->pcounters));
        memset(pf->bcounters, 0, sizeof(pf->bcounters));
        pf->state_searches = 0ULL;
        pf->state_inserts = 0ULL;
        pf->state_removals = 0ULL;
        pf->since_sec = now_sec;
        mb_spin_unlock(&pf->lock);
        break;

    case CMD_SET_STATUSIF: {
        char ifname[16] = {};
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 1U) {
                nla_copy_str(attrs + off + 4U, (size_t)l - 4U, ifname, sizeof(ifname));
            }
            off += nla_align4(l);
        }
        mb_spin_lock(&pf->lock);
        memcpy(pf->status_ifname, ifname, sizeof(pf->status_ifname));
        mb_spin_unlock(&pf->lock);
        break;
    }

    case CMD_SET_DEBUG: {
        uint32_t dbg = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 1U) {
                dbg = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            }
            off += nla_align4(l);
        }
        mb_spin_lock(&pf->lock);
        pf->debug = dbg;
        mb_spin_unlock(&pf->lock);
        break;
    }

    case CMD_SET_TIMEOUT:
    case CMD_GET_TIMEOUT: {
        uint32_t idx = 0U, secs = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 1U) {
                idx = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            } else if (nt == 2U) {
                secs = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            }
            off += nla_align4(l);
        }
        if (idx >= 32U) {
            err = (int32_t)MB_EINVAL.code;
            break;
        }
        uint32_t old_val = 0U;
        mb_spin_lock(&pf->lock);
        old_val = pf->timeouts[idx];
        if (cmd == CMD_SET_TIMEOUT) {
            pf->timeouts[idx] = secs;
        }
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
        nl_put_u32(&nb, 2U /* PF_TO_SECONDS */, old_val);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_SET_LIMIT:
    case CMD_GET_LIMIT: {
        uint32_t idx = 0U, lim = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 1U) {
                idx = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            } else if (nt == 2U) {
                lim = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            }
            off += nla_align4(l);
        }
        if (idx >= 16U) {
            err = (int32_t)MB_EINVAL.code;
            break;
        }
        uint32_t cur = 0U;
        mb_spin_lock(&pf->lock);
        if (cmd == CMD_SET_LIMIT) {
            pf->limits[idx] = lim;
        }
        cur = pf->limits[idx];
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
        nl_put_u32(&nb, 2U /* PF_LI_LIMIT */, cur);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_GET_STATUS: {
        uint32_t active_states = 0U;
        mb_spin_lock(&pf->lock);
        bool running = atomic_load_explicit(&pf->running, memory_order_relaxed);
        uint32_t since = (uint32_t)pf->since_sec;
        uint32_t dbg = pf->debug;
        uint32_t hid = pf->hostid;
        uint32_t reass = pf->reass;
        char sif[16];
        memcpy(sif, pf->status_ifname, sizeof(sif));
        uint64_t cnt_m = pf->cnt_match;
        uint64_t cnt_d = pf->cnt_drops;
        uint64_t pcnt[8];
        uint64_t bcnt[4];
        memcpy(pcnt, pf->pcounters, sizeof(pcnt));
        memcpy(bcnt, pf->bcounters, sizeof(bcnt));
        uint64_t fcnt[3] = { pf->state_searches, pf->state_inserts, pf->state_removals };
        if (pf->states != nullptr) {
            for (size_t i = 0U; i < PF_MAX_STATES; i++) {
                if (pf->states[i].active) {
                    active_states++;
                }
            }
        }
        mb_spin_unlock(&pf->lock);

        static const char *const pfres_names[2] = { "match", "bad-offset" };
        uint64_t pfres_vals[2] = { cnt_m, cnt_d };
        static const char *const fcnt_names[3] = { "searches", "inserts", "removals" };

        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_GET_STATUS);
        nl_put_str(&nb, 1U /* PF_GS_IFNAME */, sif);
        nl_put_u8(&nb, 2U /* PF_GS_RUNNING */, running ? 1U : 0U);
        nl_put_u32(&nb, 3U /* PF_GS_SINCE */, since);
        nl_put_u32(&nb, 4U /* PF_GS_DEBUG */, dbg);
        nl_put_u32(&nb, 5U /* PF_GS_HOSTID */, hid);
        nl_put_u32(&nb, 6U /* PF_GS_STATES */, active_states);
        nl_put_u32(&nb, 7U /* PF_GS_SRC_NODES */, 0U);
        nl_put_u32(&nb, 8U /* PF_GS_REASSEMBLE */, reass);
        nl_put_u32(&nb, 9U /* PF_GS_SYNCOOKIES_ACTIVE */, 0U);
        nl_put_counter_list(&nb, 10U /* PF_GS_COUNTERS */, pfres_names, pfres_vals, 2U);
        nl_put_counter_list(&nb, 12U /* PF_GS_FCOUNTERS */, fcnt_names, fcnt, 3U);
        nl_put_u64(&nb, 18U /* PF_GS_FRAGMENTS */, 0ULL);

        size_t b_nest = nl_nest_begin(&nb, 16U /* PF_GS_BCOUNTERS */);
        for (size_t i = 0U; i < 4U; i++) {
            nl_put_u64(&nb, 0U, bcnt[i]);
        }
        nl_nest_end(&nb, b_nest);

        size_t p_nest = nl_nest_begin(&nb, 15U /* PF_GS_PCOUNTERS */);
        for (size_t i = 0U; i < 8U; i++) {
            nl_put_u64(&nb, 0U, pcnt[i]);
        }
        nl_nest_end(&nb, p_nest);

        uint8_t chksum[16] = {};
        nl_put_raw(&nb, 14U /* PF_GS_CHKSUM */, chksum, sizeof(chksum));
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_BEGIN:
    case CMD_COMMIT:
    case CMD_ROLLBACK: {
        uint32_t rs_nums[16] = {};
        uint32_t tickets[16] = {};
        char anchors[16][64] = {};
        size_t ntrans = 0U;

        size_t off = 0U;
        while (off + 4U <= alen_tot && ntrans < 16U) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 1U /* PF_TR_TRANS */) {
                const uint8_t *sub = attrs + off + 4U;
                size_t slen = (size_t)l - 4U;
                size_t soff = 0U;
                while (soff + 4U <= slen) {
                    uint16_t sl = 0U, st = 0U;
                    memcpy(&sl, sub + soff, 2U);
                    memcpy(&st, sub + soff + 2U, 2U);
                    if (sl < 4U || soff + sl > slen) {
                        break;
                    }
                    uint16_t snt = (uint16_t)(st & PF_NLA_TYPE_MASK);
                    if (snt == 1U /* PF_TE_RULESET_NUM */) {
                        rs_nums[ntrans] = nla_u32(sub + soff + 4U, (size_t)sl - 4U);
                    } else if (snt == 2U /* PF_TE_ANCHOR */) {
                        nla_copy_str(sub + soff + 4U, (size_t)sl - 4U, anchors[ntrans],
                                     sizeof(anchors[ntrans]));
                    } else if (snt == 3U /* PF_TE_TICKET */) {
                        tickets[ntrans] = nla_u32(sub + soff + 4U, (size_t)sl - 4U);
                    }
                    soff += nla_align4(sl);
                }
                ntrans++;
            }
            off += nla_align4(l);
        }

        if (cmd == CMD_BEGIN) {
            pf_ruleset_t *allocs[16] = {};
            for (size_t i = 0U; i < ntrans; i++) {
                if (rs_nums[i] < PF_NUM_RULESETS) {
                    allocs[i] =
                        (pf_ruleset_t *)mb_kmalloc(sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
                    if (allocs[i] != nullptr) {
                        memset(allocs[i], 0, sizeof(pf_ruleset_t));
                    }
                }
            }
            pf_ruleset_t *to_free[16] = {};
            size_t nfree = 0U;
            mb_spin_lock(&pf->lock);
            for (size_t i = 0U; i < ntrans; i++) {
                uint32_t tk = pf->next_ticket++;
                tickets[i] = tk;
                if (rs_nums[i] < PF_NUM_RULESETS && allocs[i] != nullptr) {
                    allocs[i]->ticket = tk;
                    if (pf->staging_rs[rs_nums[i]] != nullptr) {
                        to_free[nfree++] = pf->staging_rs[rs_nums[i]];
                    }
                    pf->staging_rs[rs_nums[i]] = allocs[i];
                    allocs[i] = nullptr;
                }
            }
            mb_spin_unlock(&pf->lock);
            for (size_t i = 0U; i < nfree; i++) {
                mb_kfree(to_free[i], sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
            }
            for (size_t i = 0U; i < ntrans; i++) {
                if (allocs[i] != nullptr) {
                    mb_kfree(allocs[i], sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
                }
            }
        } else if (cmd == CMD_COMMIT) {
            pf_ruleset_t *to_free[16] = {};
            size_t nfree = 0U;
            mb_spin_lock(&pf->lock);
            for (size_t i = 0U; i < ntrans; i++) {
                if (rs_nums[i] < PF_NUM_RULESETS && pf->staging_rs[rs_nums[i]] != nullptr) {
                    to_free[nfree++] = pf->active_rs[rs_nums[i]];
                    pf->active_rs[rs_nums[i]] = pf->staging_rs[rs_nums[i]];
                    pf->staging_rs[rs_nums[i]] = nullptr;
                }
            }
            mb_spin_unlock(&pf->lock);
            for (size_t i = 0U; i < nfree; i++) {
                if (to_free[i] != nullptr) {
                    mb_kfree(to_free[i], sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
                }
            }
        } else { /* ROLLBACK */
            pf_ruleset_t *to_free[16] = {};
            size_t nfree = 0U;
            mb_spin_lock(&pf->lock);
            for (size_t i = 0U; i < ntrans; i++) {
                if (rs_nums[i] < PF_NUM_RULESETS && pf->staging_rs[rs_nums[i]] != nullptr) {
                    to_free[nfree++] = pf->staging_rs[rs_nums[i]];
                    pf->staging_rs[rs_nums[i]] = nullptr;
                }
            }
            mb_spin_unlock(&pf->lock);
            for (size_t i = 0U; i < nfree; i++) {
                mb_kfree(to_free[i], sizeof(pf_ruleset_t), alignof(pf_ruleset_t));
            }
        }

        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
        nl_put_u32(&nb, 0U /* PF_TR_UNSPEC */, 0U);
        for (size_t i = 0U; i < ntrans; i++) {
            size_t st = nl_nest_begin(&nb, 1U /* PF_TR_TRANS */);
            nl_put_u32(&nb, 1U /* PF_TE_RULESET_NUM */, rs_nums[i]);
            nl_put_str(&nb, 2U /* PF_TE_ANCHOR */, anchors[i]);
            nl_put_u32(&nb, 3U /* PF_TE_TICKET */, tickets[i]);
            nl_nest_end(&nb, st);
        }
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_BEGIN_ADDRS: {
        uint32_t pt = 0U;
        mb_spin_lock(&pf->lock);
        pt = pf->next_ticket++;
        pf->pool_ticket = pt;
        pf->staging_pool_cnt = 0U;
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_BEGIN_ADDRS);
        nl_put_u32(&nb, 1U /* PF_BA_TICKET */, pt);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_ADD_ADDR: {
        pf_pool_addr_t pa = {};
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 9U /* PF_AA_ADDR */) {
                const uint8_t *sub = attrs + off + 4U;
                size_t slen = (size_t)l - 4U;
                size_t soff = 0U;
                while (soff + 4U <= slen) {
                    uint16_t sl = 0U, st = 0U;
                    memcpy(&sl, sub + soff, 2U);
                    memcpy(&st, sub + soff + 2U, 2U);
                    if (sl < 4U || soff + sl > slen) {
                        break;
                    }
                    uint16_t snt = (uint16_t)(st & PF_NLA_TYPE_MASK);
                    if (snt == 1U /* PF_PA_ADDR */) {
                        parse_addr_wrap(sub + soff + 4U, (size_t)sl - 4U, &pa.addr_type, pa.addr,
                                        pa.mask, pa.ifname, sizeof(pa.ifname), pa.tblname,
                                        sizeof(pa.tblname));
                    } else if (snt == 2U /* PF_PA_IFNAME */) {
                        nla_copy_str(sub + soff + 4U, (size_t)sl - 4U, pa.ifname,
                                     sizeof(pa.ifname));
                    } else if (snt == 3U /* PF_PA_AF */) {
                        pa.af = nla_u8(sub + soff + 4U, (size_t)sl - 4U);
                    }
                    soff += nla_align4(sl);
                }
            }
            off += nla_align4(l);
        }
        mb_spin_lock(&pf->lock);
        if (pf->staging_pool_cnt < PF_MAX_POOL_ADDRS) {
            pf->staging_pool[pf->staging_pool_cnt++] = pa;
        }
        mb_spin_unlock(&pf->lock);
        break;
    }

    case CMD_ADDRULE: {
        pf_rule_t *rule = (pf_rule_t *)mb_kmalloc(sizeof(pf_rule_t), alignof(pf_rule_t));
        if (rule == nullptr) {
            err = (int32_t)MB_ENOMEM.code;
            break;
        }
        memset(rule, 0, sizeof(*rule));
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 5U /* PF_ART_RULE */) {
                parse_rule_nested(attrs + off + 4U, (size_t)l - 4U, rule);
            }
            off += nla_align4(l);
        }
        size_t rs_num = pf_action_to_rsnum(rule->core.action);
        if (rs_num >= PF_NUM_RULESETS) {
            mb_kfree(rule, sizeof(pf_rule_t), alignof(pf_rule_t));
            err = (int32_t)MB_EINVAL.code;
            break;
        }
        mb_spin_lock(&pf->lock);
        pf_ruleset_t *target = pf->staging_rs[rs_num];
        if (target == nullptr) {
            target = pf->active_rs[rs_num];
        }
        if (target == nullptr || target->count >= PF_MAX_RULES) {
            err = (int32_t)MB_ENOSPC.code;
        } else {
            if (pf->staging_pool_cnt > 0U) {
                rule->has_pool_addr = true;
                rule->pool_addr = pf->staging_pool[0];
                pf->staging_pool_cnt = 0U;
            }
            rule->core.nr = (uint32_t)target->count;
            target->rules[target->count++] = *rule;
        }
        mb_spin_unlock(&pf->lock);
        mb_kfree(rule, sizeof(pf_rule_t), alignof(pf_rule_t));
        break;
    }

    case CMD_GETRULES: {
        uint8_t action = MB_PF_PASS;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 2U /* PF_GR_ACTION */) {
                action = nla_u8(attrs + off + 4U, (size_t)l - 4U);
            }
            off += nla_align4(l);
        }
        size_t rs_num = pf_action_to_rsnum(action);
        if (rs_num >= PF_NUM_RULESETS) {
            err = (int32_t)MB_EINVAL.code;
            break;
        }
        uint32_t nr = 0U, tk = 0U;
        mb_spin_lock(&pf->lock);
        if (pf->active_rs[rs_num] != nullptr) {
            nr = (uint32_t)pf->active_rs[rs_num]->count;
            tk = pf->active_rs[rs_num]->ticket;
        }
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_GETRULES);
        nl_put_u32(&nb, 3U /* PF_GR_NR */, nr);
        nl_put_u32(&nb, 4U /* PF_GR_TICKET */, tk);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_GETRULE: {
        uint8_t action = MB_PF_PASS;
        uint32_t nr = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 2U /* PF_GR_ACTION */) {
                action = nla_u8(attrs + off + 4U, (size_t)l - 4U);
            } else if (nt == 3U /* PF_GR_NR */) {
                nr = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            }
            off += nla_align4(l);
        }
        size_t rs_num = pf_action_to_rsnum(action);
        pf_rule_t *rcopy = (pf_rule_t *)mb_kmalloc(sizeof(pf_rule_t), alignof(pf_rule_t));
        if (rcopy == nullptr) {
            err = (int32_t)MB_ENOMEM.code;
            break;
        }
        bool found = false;
        mb_spin_lock(&pf->lock);
        if (rs_num < PF_NUM_RULESETS && pf->active_rs[rs_num] != nullptr &&
            nr < pf->active_rs[rs_num]->count) {
            *rcopy = pf->active_rs[rs_num]->rules[nr];
            found = true;
        }
        mb_spin_unlock(&pf->lock);
        if (!found) {
            mb_kfree(rcopy, sizeof(pf_rule_t), alignof(pf_rule_t));
            err = (int32_t)MB_EBUSY.code;
            break;
        }
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_GETRULE);
        nl_put_rule_fields(&nb, rcopy);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        mb_kfree(rcopy, sizeof(pf_rule_t), alignof(pf_rule_t));
        break;
    }

    case CMD_GET_ADDRS:
    case CMD_GET_ADDR: {
        uint8_t r_action = MB_PF_NAT;
        uint32_t r_num = 0U;
        uint32_t nr = 0U;
        uint32_t which = 0U;
        bool has_which = false;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 3U /* PF_AA_NR */) {
                nr = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            } else if (nt == 4U /* PF_AA_R_NUM */) {
                r_num = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            } else if (nt == 5U /* PF_AA_R_ACTION */) {
                r_action = nla_u8(attrs + off + 4U, (size_t)l - 4U);
            } else if (nt == 10U /* PF_AA_WHICH */) {
                which = nla_u32(attrs + off + 4U, (size_t)l - 4U);
                has_which = true;
            }
            off += nla_align4(l);
        }
        size_t rs_num = pf_action_to_rsnum(r_action);
        bool has_pa = false;
        pf_pool_addr_t pa = {};
        uint32_t tk = 1U;
        mb_spin_lock(&pf->lock);
        if (rs_num < PF_NUM_RULESETS && pf->active_rs[rs_num] != nullptr &&
            r_num < pf->active_rs[rs_num]->count) {
            const pf_rule_t *r = &pf->active_rs[rs_num]->rules[r_num];
            tk = pf->active_rs[rs_num]->ticket;
            bool is_nat = (r->core.action == MB_PF_NAT || r->core.action == MB_PF_BINAT);
            bool is_rdr = (r->core.action == MB_PF_RDR);
            bool which_ok = !has_which || which == 0U ||
                            ((which == 1U || which == MB_PF_NAT) && is_nat) ||
                            (which == MB_PF_RDR && is_rdr);
            if (r->has_pool_addr && which_ok) {
                has_pa = true;
                pa = r->pool_addr;
            }
        }
        mb_spin_unlock(&pf->lock);

        if (cmd == CMD_GET_ADDRS) {
            nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_GET_ADDRS);
            nl_put_u32(&nb, 2U /* PF_AA_TICKET */, tk);
            nl_put_u32(&nb, 3U /* PF_AA_NR */, has_pa ? 1U : 0U);
            nl_finish_and_send(&nb, reply_fn, reply_ctx);
        } else {
            if (!has_pa || nr > 0U) {
                err = (int32_t)MB_ENOENT.code;
                break;
            }
            nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_GET_ADDR);
            nl_put_u32(&nb, 2U /* PF_AA_TICKET */, tk);
            nl_put_u32(&nb, 3U /* PF_AA_NR */, 0U);
            size_t st = nl_nest_begin(&nb, 9U /* PF_AA_ADDR */);
            nl_put_addr_wrap(&nb, 1U /* PF_PA_ADDR */, pa.addr_type, pa.addr, pa.mask, pa.ifname,
                             pa.tblname);
            nl_put_str(&nb, 2U /* PF_PA_IFNAME */, pa.ifname);
            nl_put_u8(&nb, 3U /* PF_PA_AF */, pa.af);
            nl_nest_end(&nb, st);
            nl_finish_and_send(&nb, reply_fn, reply_ctx);
        }
        break;
    }

    case CMD_GET_RULESETS:
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_GET_RULESETS);
        nl_put_u32(&nb, 2U /* PF_RS_NR */, 0U);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;

    case CMD_GET_RULESET:
        err = (int32_t)MB_EINVAL.code;
        break;

    case CMD_GETSTATES: {
        pf_state_t *snap =
            (pf_state_t *)mb_kmalloc(PF_MAX_STATES * sizeof(pf_state_t), alignof(pf_state_t));
        size_t nst = 0U;
        if (snap != nullptr) {
            mb_spin_lock(&pf->lock);
            if (pf->states != nullptr) {
                for (size_t i = 0U; i < PF_MAX_STATES; i++) {
                    if (pf->states[i].active) {
                        snap[nst++] = pf->states[i];
                    }
                }
            }
            mb_spin_unlock(&pf->lock);
            for (size_t i = 0U; i < nst; i++) {
                const pf_state_t *st = &snap[i];
                nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 2U /* NLM_F_MULTI */, seq, pid,
                              CMD_GETSTATES);
                nl_put_u64(&nb, 1U /* PF_ST_ID */, st->id);
                nl_put_u32(&nb, 2U /* PF_ST_CREATORID */, st->creatorid);
                nl_put_str(&nb, 3U /* PF_ST_IFNAME */, st->ifname);
                nl_put_str(&nb, 4U /* PF_ST_ORIG_IFNAME */, st->ifname);
                nl_put_state_key(&nb, 5U /* PF_ST_KEY_WIRE */, &st->key_wire);
                nl_put_state_key(&nb, 6U /* PF_ST_KEY_STACK */, &st->key_orig);
                nl_put_state_peer(&nb, 7U /* PF_ST_PEER_SRC */, st->src_state);
                nl_put_state_peer(&nb, 8U /* PF_ST_PEER_DST */, st->dst_state);
                nl_put_u32(&nb, 10U /* PF_ST_RULE */, st->rule_nr);
                nl_put_u32(&nb, 11U /* PF_ST_ANCHOR */, 0xFFFFFFFFU);
                nl_put_u32(&nb, 12U /* PF_ST_NAT_RULE */, 0xFFFFFFFFU);
                nl_put_u32(&nb, 13U /* PF_ST_CREATION */,
                           (uint32_t)(now_sec >= st->creation_sec ? now_sec - st->creation_sec
                                                                  : 0ULL));
                nl_put_u32(&nb, 14U /* PF_ST_EXPIRE */,
                           (uint32_t)(st->expire_sec > now_sec ? st->expire_sec - now_sec : 0ULL));
                nl_put_u64(&nb, 15U /* PF_ST_PACKETS0 */, st->packets[0]);
                nl_put_u64(&nb, 16U /* PF_ST_PACKETS1 */, st->packets[1]);
                nl_put_u64(&nb, 17U /* PF_ST_BYTES0 */, st->bytes[0]);
                nl_put_u64(&nb, 18U /* PF_ST_BYTES1 */, st->bytes[1]);
                nl_put_u8(&nb, 19U /* PF_ST_AF */, st->af);
                nl_put_u8(&nb, 21U /* PF_ST_PROTO */, st->proto);
                nl_put_u8(&nb, 22U /* PF_ST_DIRECTION */, st->direction);
                nl_finish_and_send(&nb, reply_fn, reply_ctx);
            }
            mb_kfree(snap, PF_MAX_STATES * sizeof(pf_state_t), alignof(pf_state_t));
        }
        nl_send_done_msg(seq, pid, reply_fn, reply_ctx);
        sent_done = true;
        break;
    }

    case CMD_GETCREATORS: {
        uint32_t hid = 0U;
        mb_spin_lock(&pf->lock);
        hid = pf->hostid;
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 2U /* NLM_F_MULTI */, seq, pid, CMD_GETCREATORS);
        nl_put_u32(&nb, 2U /* PF_ST_CREATORID */, hid);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        nl_send_done_msg(seq, pid, reply_fn, reply_ctx);
        sent_done = true;
        break;
    }

    case CMD_CLRSTATES:
    case CMD_KILLSTATES: {
        uint32_t killed = 0U;
        mb_spin_lock(&pf->lock);
        if (pf->states != nullptr) {
            for (size_t i = 0U; i < PF_MAX_STATES; i++) {
                if (pf->states[i].active) {
                    pf->states[i].active = false;
                    pf->state_removals++;
                    killed++;
                }
            }
        }
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
        nl_put_u32(&nb, 13U /* PF_CS_KILLED */, killed);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_CLEAR_TABLES: {
        uint32_t ndel = 0U;
        mb_spin_lock(&pf->lock);
        if (pf->tables != nullptr) {
            for (size_t i = 0U; i < PF_MAX_TABLES; i++) {
                if (pf->tables[i].active) {
                    pf->tables[i].active = false;
                    ndel++;
                }
            }
        }
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, CMD_CLEAR_TABLES);
        nl_put_u32(&nb, 5U /* PF_T_NBR_DELETED */, ndel);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_ADD_TABLE:
    case CMD_DEL_TABLE: {
        char tname[64] = {};
        char tanchor[64] = {};
        uint32_t tflags = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 1U) {
                nla_copy_str(attrs + off + 4U, (size_t)l - 4U, tanchor, sizeof(tanchor));
            } else if (nt == 2U) {
                nla_copy_str(attrs + off + 4U, (size_t)l - 4U, tname, sizeof(tname));
            } else if (nt == 3U) {
                tflags = nla_u32(attrs + off + 4U, (size_t)l - 4U);
            }
            off += nla_align4(l);
        }
        uint32_t nchg = 0U;
        mb_spin_lock(&pf->lock);
        if (cmd == CMD_ADD_TABLE) {
            pf_table_t *ex = pf_find_or_create_table_locked(pf, tname, tanchor, tflags, false);
            if (ex == nullptr) {
                if (pf_find_or_create_table_locked(pf, tname, tanchor, tflags, true) != nullptr) {
                    nchg = 1U;
                } else {
                    err = (int32_t)MB_ENOSPC.code;
                }
            }
        } else {
            pf_table_t *ex = pf_find_or_create_table_locked(pf, tname, tanchor, 0U, false);
            if (ex != nullptr) {
                ex->active = false;
                nchg = 1U;
            }
        }
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
        nl_put_u32(&nb, (cmd == CMD_ADD_TABLE) ? 6U /* PF_T_NBR_ADDED */ : 5U /* PF_T_NBR_DELETED */,
                   nchg);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_GET_TSTATS: {
        mb_spin_lock(&pf->lock);
        if (pf->tables != nullptr) {
            for (size_t i = 0U; i < PF_MAX_TABLES; i++) {
                if (!pf->tables[i].active) {
                    continue;
                }
                const pf_table_t *tb = &pf->tables[i];
                nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 2U /* NLM_F_MULTI */, seq, pid,
                              CMD_GET_TSTATS);
                size_t ts = nl_nest_begin(&nb, 1U /* PF_TS_TABLE */);
                nl_put_str(&nb, 1U /* PF_T_ANCHOR */, tb->anchor);
                nl_put_str(&nb, 2U /* PF_T_NAME */, tb->name);
                nl_put_u32(&nb, 3U /* PF_T_TABLE_FLAGS */, tb->flags);
                nl_nest_end(&nb, ts);
                nl_put_u64(&nb, 4U /* PF_TS_MATCH */, tb->match_cnt);
                nl_put_u64(&nb, 5U /* PF_TS_NOMATCH */, tb->nomatch_cnt);
                nl_put_u64(&nb, 6U /* PF_TS_TZERO */, tb->tzero);
                nl_put_u64(&nb, 7U /* PF_TS_CNT */, (uint64_t)tb->count);
                nl_finish_and_send(&nb, reply_fn, reply_ctx);
            }
        }
        mb_spin_unlock(&pf->lock);
        nl_send_done_msg(seq, pid, reply_fn, reply_ctx);
        sent_done = true;
        break;
    }

    case CMD_CLR_TSTATS:
    case CMD_CLR_ADDRS: {
        char tname[64] = {};
        char tanchor[64] = {};
        uint32_t tflags = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 1U && cmd == CMD_CLR_ADDRS) {
                parse_table_nested(attrs + off + 4U, (size_t)l - 4U, tname, sizeof(tname), tanchor,
                                   sizeof(tanchor), &tflags);
            } else if (nt == 2U) {
                nla_copy_str(attrs + off + 4U, (size_t)l - 4U, tname, sizeof(tname));
            }
            off += nla_align4(l);
        }
        uint32_t ndel = 0U;
        mb_spin_lock(&pf->lock);
        pf_table_t *tb = pf_find_or_create_table_locked(pf, tname, tanchor, 0U, false);
        if (tb != nullptr) {
            if (cmd == CMD_CLR_ADDRS) {
                ndel = (uint32_t)tb->count;
                tb->count = 0U;
            } else {
                tb->match_cnt = 0ULL;
                tb->nomatch_cnt = 0ULL;
                tb->tzero = now_sec;
            }
        }
        mb_spin_unlock(&pf->lock);
        nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
        nl_put_u32(&nb, 5U, ndel);
        nl_finish_and_send(&nb, reply_fn, reply_ctx);
        break;
    }

    case CMD_TABLE_ADD_ADDR:
    case CMD_TABLE_DEL_ADDR:
    case CMD_TABLE_SET_ADDR:
    case CMD_TABLE_TEST_ADDRS:
    case CMD_INA_DEFINE: {
        char tname[64] = {};
        char tanchor[64] = {};
        uint32_t tflags = 0U;
        mb_pf_table_entry_t *req_addrs = (mb_pf_table_entry_t *)mb_kmalloc(
            PF_MAX_TABLE_ADDRS * sizeof(mb_pf_table_entry_t), alignof(mb_pf_table_entry_t));
        size_t nreq = 0U;
        if (req_addrs == nullptr) {
            err = (int32_t)MB_ENOMEM.code;
            break;
        }
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            uint16_t nt = (uint16_t)(t & PF_NLA_TYPE_MASK);
            if (nt == 1U /* PF_TA_TABLE / PF_ID_TABLE */) {
                parse_table_nested(attrs + off + 4U, (size_t)l - 4U, tname, sizeof(tname), tanchor,
                                   sizeof(tanchor), &tflags);
            } else if (((cmd != CMD_INA_DEFINE && nt == 2U /* PF_TA_ADDR */) ||
                        (cmd == CMD_INA_DEFINE && nt == 4U /* PF_ID_ADDR */)) &&
                       nreq < PF_MAX_TABLE_ADDRS) {
                parse_pfr_addr_nested(attrs + off + 4U, (size_t)l - 4U, &req_addrs[nreq++]);
            }
            off += nla_align4(l);
        }

        uint32_t nadd = 0U, ndel = 0U, nchg = 0U;
        uint8_t fbacks[PF_MAX_TABLE_ADDRS] = {};
        mb_spin_lock(&pf->lock);
        bool allow_create = (cmd == CMD_TABLE_ADD_ADDR || cmd == CMD_TABLE_SET_ADDR ||
                             cmd == CMD_INA_DEFINE);
        pf_table_t *tb = pf_find_or_create_table_locked(pf, tname, tanchor, tflags, allow_create);
        if (tb == nullptr) {
            err = (int32_t)MB_ESRCH.code;
        } else if (cmd == CMD_TABLE_ADD_ADDR || cmd == CMD_INA_DEFINE) {
            for (size_t i = 0U; i < nreq; i++) {
                bool dup = false;
                for (size_t j = 0U; j < tb->count; j++) {
                    if (pf_table_addr_equal(&tb->addrs[j], &req_addrs[i])) {
                        dup = true;
                        break;
                    }
                }
                if (!dup && tb->count < PF_MAX_TABLE_ADDRS) {
                    tb->addrs[tb->count++] = req_addrs[i];
                    nadd++;
                }
            }
        } else if (cmd == CMD_TABLE_SET_ADDR) {
            ndel = (uint32_t)tb->count;
            tb->count = 0U;
            for (size_t i = 0U; i < nreq && tb->count < PF_MAX_TABLE_ADDRS; i++) {
                tb->addrs[tb->count++] = req_addrs[i];
                nadd++;
            }
        } else if (cmd == CMD_TABLE_DEL_ADDR) {
            for (size_t i = 0U; i < nreq; i++) {
                for (size_t j = 0U; j < tb->count; j++) {
                    if (pf_table_addr_equal(&tb->addrs[j], &req_addrs[i])) {
                        for (size_t k = j; k + 1U < tb->count; k++) {
                            tb->addrs[k] = tb->addrs[k + 1U];
                        }
                        tb->count--;
                        ndel++;
                        break;
                    }
                }
            }
        } else if (cmd == CMD_TABLE_TEST_ADDRS) {
            for (size_t i = 0U; i < nreq; i++) {
                bool hit = mb_pf_table_match(tb->addrs, tb->count, req_addrs[i].af,
                                             req_addrs[i].addr);
                fbacks[i] = hit ? 1U /* PFR_FB_MATCH */ : 0U /* PFR_FB_NONE */;
                if (hit) {
                    nchg++;
                }
            }
        }
        mb_spin_unlock(&pf->lock);

        if (err == 0) {
            nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
            if (cmd == CMD_TABLE_TEST_ADDRS) {
                nl_put_u32(&nb, 4U /* PF_TAS_ASTATS_COUNT */, nchg);
                for (size_t i = 0U; i < nreq; i++) {
                    nl_put_pfr_addr(&nb, 6U /* PF_TAS_ADDR */, &req_addrs[i], fbacks[i]);
                }
            } else if (cmd == CMD_INA_DEFINE) {
                nl_put_u32(&nb, 5U /* PF_ID_NADD */, nadd);
                nl_put_u32(&nb, 6U /* PF_ID_NADDR */, nadd);
            } else {
                nl_put_u32(&nb, 4U /* PF_TA_NBR_ADDED */, nadd);
                nl_put_u32(&nb, 5U /* PF_TA_NBR_DELETED */, ndel);
                nl_put_u32(&nb, 6U /* PF_TA_NBR_CHANGED */, nchg);
            }
            nl_finish_and_send(&nb, reply_fn, reply_ctx);
        }
        mb_kfree(req_addrs, PF_MAX_TABLE_ADDRS * sizeof(mb_pf_table_entry_t),
                 alignof(mb_pf_table_entry_t));
        break;
    }

    case CMD_TABLE_GET_ADDR:
    case CMD_TABLE_GET_ASTATS: {
        char tname[64] = {};
        char tanchor[64] = {};
        uint32_t tflags = 0U;
        size_t off = 0U;
        while (off + 4U <= alen_tot) {
            uint16_t l = 0U, t = 0U;
            memcpy(&l, attrs + off, 2U);
            memcpy(&t, attrs + off + 2U, 2U);
            if (l < 4U || off + l > alen_tot) {
                break;
            }
            if ((t & PF_NLA_TYPE_MASK) == 1U) {
                parse_table_nested(attrs + off + 4U, (size_t)l - 4U, tname, sizeof(tname), tanchor,
                                   sizeof(tanchor), &tflags);
            }
            off += nla_align4(l);
        }
        mb_pf_table_entry_t *snap = (mb_pf_table_entry_t *)mb_kmalloc(
            PF_MAX_TABLE_ADDRS * sizeof(mb_pf_table_entry_t), alignof(mb_pf_table_entry_t));
        size_t ncnt = 0U;
        bool found = false;
        if (snap != nullptr) {
            mb_spin_lock(&pf->lock);
            pf_table_t *tb = pf_find_or_create_table_locked(pf, tname, tanchor, 0U, false);
            if (tb != nullptr) {
                found = true;
                ncnt = tb->count;
                if (ncnt > 0U) {
                    memcpy(snap, tb->addrs, ncnt * sizeof(mb_pf_table_entry_t));
                }
            }
            mb_spin_unlock(&pf->lock);
            if (!found) {
                err = (int32_t)MB_ESRCH.code;
            } else {
                for (size_t i = 0U; i < ncnt; i++) {
                    nl_begin_genl(&nb, MB_PFNL_FAMILY_ID, 0U, seq, pid, cmd);
                    if (cmd == CMD_TABLE_GET_ADDR) {
                        if (i == 0U) {
                            nl_put_u32(&nb, 7U /* PF_TA_ADDR_COUNT */, (uint32_t)ncnt);
                        }
                        nl_put_pfr_addr(&nb, 2U /* PF_TA_ADDR */, &snap[i], 0U);
                    } else {
                        if (i == 0U) {
                            nl_put_u32(&nb, 4U /* PF_TAS_ASTATS_COUNT */, (uint32_t)ncnt);
                        }
                        size_t ast = nl_nest_begin(&nb, 2U /* PF_TAS_ASTATS */);
                        nl_put_pfr_addr(&nb, 1U /* PF_AS_ADDR */, &snap[i], 0U);
                        nl_put_u64(&nb, 4U /* PF_AS_TZERO */, now_sec);
                        nl_nest_end(&nb, ast);
                    }
                    nl_finish_and_send(&nb, reply_fn, reply_ctx);
                }
            }
            mb_kfree(snap, PF_MAX_TABLE_ADDRS * sizeof(mb_pf_table_entry_t),
                     alignof(mb_pf_table_entry_t));
        } else {
            err = (int32_t)MB_ENOMEM.code;
        }
        break;
    }

    case CMD_GET_SRCNODES:
        nl_send_done_msg(seq, pid, reply_fn, reply_ctx);
        sent_done = true;
        break;

    case CMD_OSFP_FLUSH:
    case CMD_OSFP_ADD:
    case CMD_TABLE_CLEAR_ASTATS:
        /* Clean no-op ACK */
        break;

    case CMD_OSFP_GET:
    case CMD_NATLOOK:
        err = (int32_t)MB_ENOENT.code;
        break;

    default:
        err = (int32_t)MB_EOPNOTSUPP.code;
        break;
    }

    mb_kfree(rbuf, 4096U, 16U);

    /* FreeBSD netlink sends NLMSG_ERROR (ACK or error) unless NLMSG_DONE already closed a dump. */
    if (!sent_done && (err != 0 || (flags & 4U /* NLM_F_ACK */) != 0U)) {
        nl_send_ack(seq, pid, err, req, reply_fn, reply_ctx);
    }
}

/* ---------------- Auxiliary /dev/pf DIOC* Ioctl Handler ---------------- */

mb_errno_t mb_pf_dev_ioctl(mb_netstack_t *MB_NONNULL ns, uint64_t cmd, void *MB_NULLABLE data,
                           size_t data_len) {
    mb_pf_inst_t *pf = mb_netstack_pf(ns);
    if (pf == nullptr) {
        return MB_ENXIO;
    }
    uint8_t group = (uint8_t)((cmd >> 8) & 0xFFU);
    uint8_t num = (uint8_t)(cmd & 0xFFU);
    if (group != (uint8_t)'D') {
        return MB_ENOTTY;
    }
    uint64_t now_sec = mb_net_now_ms() / 1000ULL;
    switch (num) {
    case 1U: /* DIOCSTART */
        mb_spin_lock(&pf->lock);
        if (atomic_load_explicit(&pf->running, memory_order_relaxed)) {
            mb_spin_unlock(&pf->lock);
            return MB_EEXIST;
        }
        atomic_store_explicit(&pf->running, true, memory_order_release);
        pf->since_sec = now_sec;
        mb_spin_unlock(&pf->lock);
        return MB_OK;
    case 2U: /* DIOCSTOP */
        mb_spin_lock(&pf->lock);
        if (!atomic_load_explicit(&pf->running, memory_order_relaxed)) {
            mb_spin_unlock(&pf->lock);
            return MB_ENOENT;
        }
        atomic_store_explicit(&pf->running, false, memory_order_release);
        mb_spin_unlock(&pf->lock);
        return MB_OK;
    case 22U: /* DIOCCLRSTATUS */
        mb_spin_lock(&pf->lock);
        pf->cnt_match = 0ULL;
        pf->cnt_drops = 0ULL;
        mb_spin_unlock(&pf->lock);
        return MB_OK;
    case 24U: /* DIOCSETDEBUG */
        if (data != nullptr && data_len >= 4U) {
            uint32_t v = 0U;
            memcpy(&v, data, 4U);
            mb_spin_lock(&pf->lock);
            pf->debug = v;
            mb_spin_unlock(&pf->lock);
        }
        return MB_OK;
    case 29U: /* DIOCSETTIMEOUT */
    case 30U: /* DIOCGETTIMEOUT */
        if (data != nullptr && data_len >= 8U) {
            uint32_t idx = 0U, val = 0U;
            memcpy(&idx, data, 4U);
            memcpy(&val, (const uint8_t *)data + 4U, 4U);
            if (idx >= 32U) {
                return MB_EINVAL;
            }
            mb_spin_lock(&pf->lock);
            uint32_t cur = pf->timeouts[idx];
            if (num == 29U) {
                pf->timeouts[idx] = val;
            }
            mb_spin_unlock(&pf->lock);
            memcpy((uint8_t *)data + 4U, &cur, 4U);
            return MB_OK;
        }
        return MB_EINVAL;
    case 39U: /* DIOCGETLIMIT */
    case 40U: /* DIOCSETLIMIT */
        if (data != nullptr && data_len >= 8U) {
            uint32_t idx = 0U, val = 0U;
            memcpy(&idx, data, 4U);
            memcpy(&val, (const uint8_t *)data + 4U, 4U);
            if (idx >= 16U) {
                return MB_EINVAL;
            }
            mb_spin_lock(&pf->lock);
            if (num == 40U) {
                pf->limits[idx] = val;
            }
            uint32_t cur = pf->limits[idx];
            mb_spin_unlock(&pf->lock);
            memcpy((uint8_t *)data + 4U, &cur, 4U);
            return MB_OK;
        }
        return MB_EINVAL;
    case 86U: /* DIOCSETHOSTID */
        if (data != nullptr && data_len >= 4U) {
            uint32_t v = 0U;
            memcpy(&v, data, 4U);
            mb_spin_lock(&pf->lock);
            pf->hostid = v;
            mb_spin_unlock(&pf->lock);
        }
        return MB_OK;
    case 102U: /* DIOCSETREASS */
        if (data != nullptr && data_len >= 4U) {
            uint32_t v = 0U;
            memcpy(&v, data, 4U);
            mb_spin_lock(&pf->lock);
            pf->reass = v;
            mb_spin_unlock(&pf->lock);
        }
        return MB_OK;
    case 42U: /* DIOCSTARTALTQ */
    case 43U: /* DIOCSTOPALTQ */
    case 45U: /* DIOCADDALTQ */
    case 47U: /* DIOCGETALTQS */
    case 48U: /* DIOCGETALTQ */
    case 49U: /* DIOCCHANGEALTQ */
    case 50U: /* DIOCGETQSTATS */
        return MB_ENODEV;
    case 81U: /* DIOCXBEGIN */
    case 82U: /* DIOCXCOMMIT */
    case 83U: /* DIOCXROLLBACK */
    case 85U: /* DIOCCLRSRCNODES */
    case 89U: /* DIOCSETIFFLAG */
    case 90U: /* DIOCCLRIFFLAG */
    case 91U: /* DIOCKILLSRCNODES */
    case 94U: /* DIOCGETSYNCOOKIES */
    case 95U: /* DIOCSETSYNCOOKIES */
    case 96U: /* DIOCKEEPCOUNTERS */
        return MB_OK;
    default:
        return MB_EOPNOTSUPP;
    }
}

size_t mb_pf_list_tables(mb_netstack_t *MB_NONNULL ns, mb_pf_table_info_t *MB_NONNULL out,
                         size_t max_out) {
    mb_pf_inst_t *pf = mb_netstack_pf(ns);
    if (pf == nullptr) {
        return 0U;
    }
    size_t n = 0U;
    mb_spin_lock(&pf->lock);
    if (pf->tables != nullptr) {
        for (size_t i = 0U; i < PF_MAX_TABLES && n < max_out; i++) {
            if (!pf->tables[i].active) {
                continue;
            }
            memset(&out[n], 0, sizeof(out[n]));
            size_t nl = strnlen(pf->tables[i].name, sizeof(out[n].name) - 1U);
            memcpy(out[n].name, pf->tables[i].name, nl);
            size_t al = strnlen(pf->tables[i].anchor, sizeof(out[n].anchor) - 1U);
            memcpy(out[n].anchor, pf->tables[i].anchor, al);
            out[n].flags = pf->tables[i].flags;
            n++;
        }
    }
    mb_spin_unlock(&pf->lock);
    return n;
}
