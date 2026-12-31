/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track C2 libFuzzer + ASan/UBSan target: fuzzes OpenBSM v11 record encoder
 * & untrusted record validator, MAC Biba label parser/dominance, MAC ugidfw
 * rule evaluator, MAC portacl parser, and RCTL text rule parser/formatter.
 */

#include <lib/security.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4U) {
        return 0;
    }

    /* 1. Untrusted BSM record validator + encoder round-trip */
    uint16_t ev = 0U;
    (void)mb_bsm_validate_record(data, size, &ev);

    char str[128] = {};
    size_t slen = (size < sizeof(str) - 1U) ? size : (sizeof(str) - 1U);
    memcpy(str, data, slen);
    str[slen] = '\0';

    mb_bsm_record_args_t ba = {
        .event = (uint16_t)(((uint16_t)data[0] << 8) | data[1]),
        .sec = (uint32_t)data[2],
        .pid = (uint32_t)data[3],
        .path = str,
        .text = str,
        .ret_status = data[0],
        .ret_val = data[1],
    };
    uint8_t out_bsm[512] = {};
    size_t out_len = 0U;
    if (mb_is_ok(mb_bsm_encode_record(&ba, out_bsm, sizeof(out_bsm), &out_len))) {
        (void)mb_bsm_validate_record(out_bsm, out_len, &ev);
    }

    /* 2. MAC Biba parser, formatter, and vnode check */
    mb_biba_label_t b1 = {}, b2 = {};
    if (mb_biba_parse(str, &b1)) {
        char fmt[64] = {};
        (void)mb_biba_format(&b1, fmt, sizeof(fmt));
        b2.type = (enum mb_biba_type)(data[0] % 4U);
        b2.grade = (uint16_t)data[1];
        (void)mb_biba_check_vnode(b1, b2, (data[2] & 1U) != 0U, (data[2] & 2U) != 0U);
    }

    /* 3. MAC ugidfw rule evaluator */
    mb_ugidfw_rule_t ugr = {
        .active = true,
        .s_flags = data[0] & 7U,
        .s_neg = data[1] & 7U,
        .s_uid_min = data[2],
        .s_uid_max = (uint32_t)data[2] + data[3],
        .o_flags = data[0],
        .o_neg = data[1],
        .o_type = data[2],
        .mode = (uint32_t)data[3] << 6,
    };
    mb_ugidfw_subj_t subj = { .uid = data[2], .gid = data[3], .jail_id = data[0] & 3U };
    mb_ugidfw_obj_t obj = { .uid = data[3], .gid = data[2], .type_bit = 1U << (data[1] & 6U) };
    (void)mb_ugidfw_eval_rules(&ugr, 1U, &subj, &obj, MB_UGIDFW_READ | MB_UGIDFW_WRITE,
                               (data[0] & 1U) != 0U);

    /* 4. MAC portacl parser */
    (void)mb_portacl_check(str, data[0], data[1], (data[2] & 1U) != 0U,
                           (uint16_t)(((uint16_t)data[2] << 8) | data[3]));

    /* 5. RCTL rule parser, formatter, and filter matcher */
    mb_rctl_rule_t r = {}, rf = {};
    if (mb_is_ok(mb_rctl_parse_rule(str, false, &r))) {
        char fmt[160] = {};
        (void)mb_rctl_format_rule(&r, fmt, sizeof(fmt));
        (void)mb_rctl_action_signal(r.action);
    }
    if (mb_is_ok(mb_rctl_parse_rule(str, true, &rf))) {
        (void)mb_rctl_rule_matches_filter(&r, &rf);
    }
    return 0;
}
