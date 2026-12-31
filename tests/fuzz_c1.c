/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track C1 libFuzzer + ASan/UBSan target: fuzzes untrusted jail names,
 * hierarchical fullname formatting, allow.* flag parsing, jailsys modes,
 * non-VNET IPv4/IPv6 containment, privilege matrix, and children.max logic
 * in Layer 2 lib/src/jail.c.
 */

#include <lib/jail.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4U) {
        return 0;
    }

    char s1[128] = {};
    char s2[128] = {};
    size_t half = size / 2U;
    size_t n1 = (half < sizeof(s1) - 1U) ? half : (sizeof(s1) - 1U);
    size_t n2 = ((size - half) < sizeof(s2) - 1U) ? (size - half) : (sizeof(s2) - 1U);
    memcpy(s1, data, n1);
    s1[n1] = '\0';
    memcpy(s2, data + half, n2);
    s2[n2] = '\0';

    uint32_t jid = ((uint32_t)data[0] << 8) | (uint32_t)data[1];
    (void)mb_jail_validate_component_name(s1, jid);

    char out[256] = {};
    (void)mb_jail_format_fullname(s1, s2, out, (size_t)(data[2] % 255U) + 1U);

    uint64_t bit = 0ULL;
    bool neg = false;
    (void)mb_jail_parse_allow_name(s1, &bit, &neg);

    enum mb_jail_sys mode = MB_JAIL_SYS_DISABLE;
    (void)mb_jail_parse_sys_mode((int32_t)(int8_t)data[0], &mode);

    uint32_t ip4s[4] = {};
    size_t n4 = (size >= 16U) ? ((size_t)(data[3] & 3U) + 1U) : 0U;
    for (size_t i = 0U; i < n4 && (i + 1U) * 4U <= size; i++) {
        memcpy(&ip4s[i], data + i * 4U, 4U);
    }
    uint32_t req4 = 0U;
    memcpy(&req4, data, 4U);
    uint32_t eff4 = 0U;
    enum mb_jail_sys m4 = (enum mb_jail_sys)(data[0] % 3U);
    (void)mb_jail_ip4_check(m4, (n4 > 0U) ? ip4s : nullptr, n4, req4, (data[1] & 1U) != 0U, &eff4);

    uint8_t ip6s[2][16] = {};
    size_t n6 = (size >= 32U) ? 2U : ((size >= 16U) ? 1U : 0U);
    for (size_t i = 0U; i < n6; i++) {
        memcpy(ip6s[i], data + i * 16U, 16U);
    }
    uint8_t req6[16] = {};
    if (size >= 16U) {
        memcpy(req6, data + size - 16U, 16U);
    }
    uint8_t eff6[16] = {};
    (void)mb_jail_ip6_check(m4, (n6 > 0U) ? ip6s : nullptr, n6, req6, (data[2] & 1U) != 0U, eff6);

    uint64_t aflags = (uint64_t)req4;
    (void)mb_jail_priv_allowed((uint16_t)(data[3] & 31U), aflags, (data[2] & 2U) != 0U);
    (void)mb_jail_can_create_child((uint32_t)data[0], (uint32_t)data[1]);
    return 0;
}
