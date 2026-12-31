/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track C3 libFuzzer + ASan/UBSan target: fuzzes pf packet descriptor parser,
 * CIDR/port/table/rule evaluation, TCP state FSM, RFC 1624 NAT/RDR IPv4
 * rewrite, bridge L2 FDB learning/aging/lookup, 802.1Q VLAN tag encap/decap,
 * and lagg flow-hash port selection.
 */

#include <lib/pf.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8U) {
        return 0;
    }

    /* 1. pf packet parser + state key + TCP FSM */
    mb_pf_pdesc_t pd = {};
    if (mb_pf_parse_pkt(data, size, &pd)) {
        mb_pf_state_key_t kf = {}, kr = {};
        mb_pf_make_state_key(&pd, false, &kf);
        mb_pf_make_state_key(&pd, true, &kr);
        (void)mb_pf_state_key_hash(&kf);
        (void)mb_pf_state_key_equal(&kf, &kr);
        uint8_t ss = MB_PF_TCPS_CLOSED;
        uint8_t ds = MB_PF_TCPS_CLOSED;
        mb_pf_tcp_state_advance(&ss, &ds, pd.tcp_flags, true);
        mb_pf_tcp_state_advance(&ss, &ds, (uint8_t)(pd.tcp_flags ^ 0x10U), false);

        /* Rule evaluation & port matching */
        mb_pf_rule_core_t rules[2] = {};
        rules[0].action = (data[0] & 1U) ? MB_PF_DROP : MB_PF_PASS;
        rules[0].direction = (uint8_t)(data[1] % 3U);
        rules[0].quick = data[2] & 1U;
        rules[0].af = pd.af;
        rules[0].proto = (data[3] & 1U) ? pd.proto : 0U;
        rules[0].dst.port_op = (uint8_t)(data[4] % 10U);
        rules[0].dst.port[0] = (uint16_t)(((uint16_t)data[5] << 8) | data[6]);
        rules[0].dst.port[1] = (uint16_t)(((uint16_t)data[6] << 8) | data[7]);
        rules[1].action = MB_PF_PASS;
        rules[1].keep_state = 1U;
        int32_t midx = -1;
        (void)mb_pf_eval_rules(rules, 2U, &pd, MB_PF_IN, "epair0a", nullptr, nullptr, nullptr,
                               &midx);

        /* Table LPM match */
        mb_pf_table_entry_t tbl[2] = {};
        tbl[0].af = pd.af;
        tbl[0].prefix_len = data[4];
        tbl[0].neg = 0U;
        memcpy(tbl[0].addr, pd.src, 16U);
        tbl[1].af = pd.af;
        tbl[1].prefix_len = data[5];
        tbl[1].neg = 1U;
        memcpy(tbl[1].addr, pd.dst, 16U);
        (void)mb_pf_table_match(tbl, 2U, pd.af, pd.src);
    }

    /* 2. RFC 1624 IPv4 NAT/RDR rewrite */
    uint8_t pkt_mut[256] = {};
    size_t clen = (size < sizeof(pkt_mut)) ? size : sizeof(pkt_mut);
    memcpy(pkt_mut, data, clen);
    uint32_t nip = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                   ((uint32_t)data[2] << 8) | data[3];
    uint16_t np = (uint16_t)(((uint16_t)data[4] << 8) | data[5]);
    (void)mb_pf_rewrite_ipv4(pkt_mut, clen, (data[6] & 1U) != 0U, nip, (data[7] & 1U) != 0U, np);

    /* 3. Bridge FDB learn/lookup/age/delete/flush */
    mb_bridge_fdb_t fdb = {};
    mb_bridge_fdb_init(&fdb, (uint32_t)(1U + (data[0] & 31U)), (uint32_t)(1U + data[1]));
    uint8_t mac[6] = { (uint8_t)(data[0] & 0xFEU), data[1], data[2], data[3], data[4], data[5] };
    mb_bridge_fdb_learn(&fdb, mac, (uint32_t)(1U + (data[6] & 7U)), (uint64_t)data[7],
                        (data[2] & 1U) != 0U);
    uint32_t out_port = 0U;
    (void)mb_bridge_fdb_lookup(&fdb, mac, (uint64_t)data[7] + (uint64_t)data[3], &out_port);
    mb_bridge_fdb_age(&fdb, (uint64_t)data[7] + 300ULL);
    (void)mb_bridge_fdb_delete(&fdb, mac);
    mb_bridge_fdb_flush(&fdb, (data[4] & 1U) != 0U, 0U);

    /* 4. 802.1Q / QinQ VLAN tag encap & decap */
    uint8_t tagged[264] = {};
    uint8_t untagged[264] = {};
    size_t tlen = 0U, ulen = 0U;
    uint16_t vid = (uint16_t)(((uint16_t)data[0] << 8 | data[1]) & 0x0FFFU);
    uint16_t tpid = (data[2] & 1U) ? MB_VLAN_TPID_QINQ : MB_VLAN_TPID_8021Q;
    if (mb_vlan_encap(pkt_mut, clen, tpid, vid, data[3] & 7U, tagged, sizeof(tagged), &tlen)) {
        uint16_t dtpid = 0U, dvid = 0U;
        uint8_t dpcp = 0U;
        (void)mb_vlan_decap(tagged, tlen, &dtpid, &dvid, &dpcp, untagged, sizeof(untagged), &ulen);
    }

    /* 5. lagg flow hash & port selection */
    uint32_t ports[4] = { 2U, 3U, 4U, 5U };
    uint32_t rr = data[0];
    uint32_t chosen = 0U;
    (void)mb_lagg_select_port(data[1] % 6U, ports, 1U + (data[2] & 3U), data, size, data[3] & 7U,
                              &rr, &chosen);
    return 0;
}
