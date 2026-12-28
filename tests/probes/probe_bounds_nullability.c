/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Positive probe: nullability completeness and counted_by flexible array members. */

#include <mb/types.h>

struct probe_packet {
    size_t len;
    uint8_t data[] MB_COUNTED_BY(len);
};

uint8_t probe_first_byte(const struct probe_packet *MB_NULLABLE pkt);
uint8_t probe_first_byte(const struct probe_packet *MB_NULLABLE pkt) {
    if (pkt == nullptr || pkt->len == 0) {
        return 0;
    }
    return pkt->data[0];
}
