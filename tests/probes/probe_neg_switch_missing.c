/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — non-exhaustive switch over typed state enum. */

#include <mb/types.h>

enum neg_state : uint8_t {
    NEG_A = 0,
    NEG_B = 1,
    NEG_C = 2,
};

int neg_missing_case(enum neg_state s);
int neg_missing_case(enum neg_state s) {
    switch (s) {
    case NEG_A:
        return 1;
    case NEG_B:
        return 2;
    }
    return 0;
}
