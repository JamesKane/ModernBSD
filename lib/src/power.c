/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 Power Islands, SCMI v2.0 Edge Validator, Performance Domains, and
 * Unified Thermal Group Budget Controller (docs/lld/islands.md,
 * docs/lld/thermal-budget.md). Zero raw-boundary lines, zero floating point.
 */

#include <lib/power.h>
#include <mb/mem.h>

static void copy_label(char *MB_NONNULL dst, size_t dst_sz, const char *MB_NONNULL src) {
    size_t n = strnlen(src, dst_sz - 1U);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* =========================================================================
 * Power Islands State Machine
 * ========================================================================= */

const char *MB_NONNULL mb_island_state_name(enum mb_island_state st) {
    switch (st) {
    case MB_ISLAND_OFF:
        return "OFF";
    case MB_ISLAND_POWERING_UP:
        return "POWERING_UP";
    case MB_ISLAND_ON:
        return "ON";
    case MB_ISLAND_IDLE_WAIT:
        return "IDLE_WAIT";
    case MB_ISLAND_POWERING_DOWN:
        return "POWERING_DOWN";
    case MB_ISLAND_FAILED:
        return "FAILED";
    }
    return "UNKNOWN";
}

void mb_island_mgr_init(mb_island_mgr_t *MB_NONNULL mgr, const mb_power_step_ops_t *MB_NULLABLE ops,
                        void *MB_NULLABLE ops_ctx) {
    memset(mgr, 0, sizeof(*mgr));
    if (ops != nullptr) {
        mgr->ops = *ops;
    }
    mgr->ops_ctx = ops_ctx;
}

static bool island_creates_cycle(const mb_island_mgr_t *MB_NONNULL mgr, uint16_t start_parent) {
    uint16_t cur = start_parent;
    for (size_t hops = 0U; hops <= MB_MAX_ISLANDS; hops++) {
        if (cur == MB_ISLAND_NONE) {
            return false;
        }
        if (cur >= mgr->count || !mgr->islands[cur].used) {
            return true;
        }
        cur = mgr->islands[cur].desc.parent_id;
    }
    return true;
}

mb_errno_t mb_island_register(mb_island_mgr_t *MB_NONNULL mgr,
                              const mb_island_desc_t *MB_NONNULL desc,
                              uint16_t *MB_NONNULL out_id) {
    if (mgr->count >= MB_MAX_ISLANDS || desc->step_count > MB_MAX_ISLAND_STEPS) {
        return MB_ENOSPC;
    }
    if (desc->parent_id != MB_ISLAND_NONE) {
        if (desc->parent_id >= mgr->count || !mgr->islands[desc->parent_id].used ||
            island_creates_cycle(mgr, desc->parent_id)) {
            return MB_EINVAL;
        }
    }
    for (uint8_t i = 0U; i < desc->step_count; i++) {
        if (desc->steps[i].shared_key >= MB_MAX_SHARED_STEPS) {
            return MB_EINVAL;
        }
    }

    uint16_t id = mgr->count++;
    mb_island_t *isl = &mgr->islands[id];
    memset(isl, 0, sizeof(*isl));
    isl->used = true;
    isl->id = id;
    isl->desc = *desc;
    isl->failed_err = MB_OK;

    if (desc->always_on) {
        isl->state = MB_ISLAND_ON;
        isl->hold_count = 1U;
        for (uint8_t i = 0U; i < desc->step_count; i++) {
            uint16_t sk = desc->steps[i].shared_key;
            if (sk > 0U && sk < MB_MAX_SHARED_STEPS) {
                mgr->shared_refs[sk]++;
            }
        }
    } else if (desc->boot_on) {
        /* Inherited powered from firmware: arm break-even idle countdown so
         * unused islands power off cleanly once boot settles. */
        isl->state = MB_ISLAND_IDLE_WAIT;
        isl->hold_count = 0U;
        isl->idle_deadline_us = desc->breakeven_us;
        for (uint8_t i = 0U; i < desc->step_count; i++) {
            uint16_t sk = desc->steps[i].shared_key;
            if (sk > 0U && sk < MB_MAX_SHARED_STEPS) {
                mgr->shared_refs[sk]++;
            }
        }
        if (desc->parent_id != MB_ISLAND_NONE) {
            mgr->islands[desc->parent_id].hold_count++;
            mgr->islands[desc->parent_id].state = MB_ISLAND_ON;
        }
    } else {
        isl->state = MB_ISLAND_OFF;
    }

    *out_id = id;
    return MB_OK;
}

uint16_t mb_island_find_by_name(const mb_island_mgr_t *MB_NONNULL mgr, const char *MB_NONNULL name) {
    for (uint16_t i = 0U; i < mgr->count; i++) {
        if (mgr->islands[i].used && strncmp(mgr->islands[i].desc.name, name, 24U) == 0) {
            return i;
        }
    }
    return MB_ISLAND_NONE;
}

static mb_errno_t run_step_up(mb_island_mgr_t *MB_NONNULL mgr, const mb_power_step_t *MB_NONNULL st) {
    uint16_t sk = st->shared_key;
    if (sk > 0U && sk < MB_MAX_SHARED_STEPS) {
        if (mgr->shared_refs[sk] > 0U) {
            mgr->shared_refs[sk]++;
            return MB_OK;
        }
    }
    mb_errno_t err = MB_OK;
    if (mgr->ops.step_up != nullptr) {
        err = mgr->ops.step_up(mgr->ops_ctx, st);
    }
    if (mb_is_ok(err) && sk > 0U && sk < MB_MAX_SHARED_STEPS) {
        mgr->shared_refs[sk] = 1U;
    }
    return err;
}

static void run_step_down(mb_island_mgr_t *MB_NONNULL mgr, const mb_power_step_t *MB_NONNULL st) {
    uint16_t sk = st->shared_key;
    if (sk > 0U && sk < MB_MAX_SHARED_STEPS) {
        if (mgr->shared_refs[sk] == 0U) {
            return;
        }
        mgr->shared_refs[sk]--;
        if (mgr->shared_refs[sk] > 0U) {
            return;
        }
    }
    if (mgr->ops.step_down != nullptr) {
        mgr->ops.step_down(mgr->ops_ctx, st);
    }
}

static void island_power_down_now(mb_island_mgr_t *MB_NONNULL mgr, mb_island_t *MB_NONNULL isl,
                                  uint64_t now_us) {
    if (isl->desc.always_on) {
        return;
    }
    isl->state = MB_ISLAND_POWERING_DOWN;
    if (mgr->ops.pre_power_down != nullptr) {
        mgr->ops.pre_power_down(mgr->ops_ctx, isl->id);
    }
    for (uint8_t idx = isl->desc.step_count; idx > 0U; idx--) {
        run_step_down(mgr, &isl->desc.steps[idx - 1U]);
    }
    isl->state = MB_ISLAND_OFF;
    isl->idle_deadline_us = 0ULL;
    isl->down_count++;

    if (isl->desc.parent_id != MB_ISLAND_NONE && isl->desc.parent_id < mgr->count) {
        (void)mb_island_release_at(mgr, isl->desc.parent_id, now_us);
    }
}

mb_errno_t mb_island_hold_sync(mb_island_mgr_t *MB_NONNULL mgr, uint16_t id, uint64_t now_us) {
    if (id >= mgr->count || !mgr->islands[id].used) {
        return MB_ENOENT;
    }
    mb_island_t *isl = &mgr->islands[id];

    switch (isl->state) {
    case MB_ISLAND_ON:
        if (isl->hold_count == UINT32_MAX) {
            return MB_EOVERFLOW;
        }
        isl->hold_count++;
        return MB_OK;

    case MB_ISLAND_IDLE_WAIT:
        /* Break-even timer cancelled: zero hardware transition needed! */
        isl->state = MB_ISLAND_ON;
        isl->idle_deadline_us = 0ULL;
        isl->hold_count++;
        isl->cancel_count++;
        return MB_OK;

    case MB_ISLAND_FAILED:
        return mb_is_err(isl->failed_err) ? isl->failed_err : MB_EIO;

    case MB_ISLAND_POWERING_UP:
    case MB_ISLAND_POWERING_DOWN:
        return MB_EAGAIN;

    case MB_ISLAND_OFF:
        break;
    }

    /* Acquire parent island first if present. */
    if (isl->desc.parent_id != MB_ISLAND_NONE) {
        mb_errno_t perr = mb_island_hold_sync(mgr, isl->desc.parent_id, now_us);
        if (mb_is_err(perr)) {
            return perr;
        }
    }

    isl->state = MB_ISLAND_POWERING_UP;
    for (uint8_t k = 0U; k < isl->desc.step_count; k++) {
        mb_errno_t err = run_step_up(mgr, &isl->desc.steps[k]);
        if (mb_is_err(err)) {
            /* Deterministic reverse rollback of completed steps k-1..0. */
            for (uint8_t r = k; r > 0U; r--) {
                run_step_down(mgr, &isl->desc.steps[r - 1U]);
            }
            if (isl->desc.parent_id != MB_ISLAND_NONE) {
                (void)mb_island_release_at(mgr, isl->desc.parent_id, now_us);
            }
            isl->state = MB_ISLAND_FAILED;
            isl->failed_step = k;
            isl->failed_err = err;
            isl->hold_count = 0U;
            isl->fail_count++;
            return err;
        }
    }

    isl->state = MB_ISLAND_ON;
    isl->hold_count = 1U;
    isl->up_count++;
    return MB_OK;
}

mb_errno_t mb_island_release_at(mb_island_mgr_t *MB_NONNULL mgr, uint16_t id, uint64_t now_us) {
    if (id >= mgr->count || !mgr->islands[id].used) {
        return MB_ENOENT;
    }
    mb_island_t *isl = &mgr->islands[id];
    if (isl->hold_count == 0U) {
        return MB_EINVAL;
    }
    if (isl->desc.always_on) {
        if (isl->hold_count > 1U) {
            isl->hold_count--;
        }
        return MB_OK;
    }

    isl->hold_count--;
    if (isl->hold_count > 0U) {
        return MB_OK;
    }

    if (isl->desc.breakeven_us == 0ULL) {
        island_power_down_now(mgr, isl, now_us);
    } else {
        uint64_t dl = 0ULL;
        if (ckd_add(&dl, now_us, isl->desc.breakeven_us)) {
            dl = UINT64_MAX;
        }
        isl->state = MB_ISLAND_IDLE_WAIT;
        isl->idle_deadline_us = dl;
    }
    return MB_OK;
}

uint32_t mb_island_tick(mb_island_mgr_t *MB_NONNULL mgr, uint64_t now_us) {
    uint32_t powered_down = 0U;
    /* Iterate reverse registration order (children before parents). */
    for (uint16_t idx = mgr->count; idx > 0U; idx--) {
        mb_island_t *isl = &mgr->islands[idx - 1U];
        if (!isl->used || isl->desc.always_on) {
            continue;
        }
        if (isl->state == MB_ISLAND_IDLE_WAIT && isl->hold_count == 0U &&
            now_us >= isl->idle_deadline_us) {
            island_power_down_now(mgr, isl, now_us);
            powered_down++;
        }
    }
    return powered_down;
}

mb_errno_t mb_island_reset_failed(mb_island_mgr_t *MB_NONNULL mgr, uint16_t id) {
    if (id >= mgr->count || !mgr->islands[id].used) {
        return MB_ENOENT;
    }
    mb_island_t *isl = &mgr->islands[id];
    if (isl->state != MB_ISLAND_FAILED) {
        return MB_EINVAL;
    }
    isl->state = MB_ISLAND_OFF;
    isl->failed_step = 0U;
    isl->failed_err = MB_OK;
    isl->hold_count = 0U;
    return MB_OK;
}

uint32_t mb_island_power_down_all(mb_island_mgr_t *MB_NONNULL mgr, uint64_t now_us) {
    uint32_t count = 0U;
    /* Children registered after parents -> power down in reverse order. */
    for (uint16_t idx = mgr->count; idx > 0U; idx--) {
        mb_island_t *isl = &mgr->islands[idx - 1U];
        if (!isl->used || isl->desc.always_on) {
            continue;
        }
        if (isl->state == MB_ISLAND_ON || isl->state == MB_ISLAND_IDLE_WAIT) {
            isl->hold_count = 0U;
            island_power_down_now(mgr, isl, now_us);
            count++;
        }
    }
    return count;
}

void mb_island_get_stats(const mb_island_mgr_t *MB_NONNULL mgr, mb_island_summary_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    out->total = mgr->count;
    for (uint16_t i = 0U; i < mgr->count; i++) {
        const mb_island_t *isl = &mgr->islands[i];
        if (!isl->used) {
            continue;
        }
        out->total_transitions += isl->up_count + isl->down_count;
        switch (isl->state) {
        case MB_ISLAND_ON:
            out->on_count++;
            out->active_power_mw += isl->desc.active_mw;
            out->idle_power_mw += isl->desc.idle_mw;
            break;
        case MB_ISLAND_IDLE_WAIT:
            out->idle_wait_count++;
            out->idle_power_mw += isl->desc.idle_mw;
            break;
        case MB_ISLAND_OFF:
        case MB_ISLAND_POWERING_DOWN:
            out->off_count++;
            break;
        case MB_ISLAND_POWERING_UP:
            out->on_count++;
            out->active_power_mw += isl->desc.active_mw;
            break;
        case MB_ISLAND_FAILED:
            out->failed_count++;
            break;
        }
    }
}

/* =========================================================================
 * SCMI v2.0 Edge Response Validation & Decoding
 * ========================================================================= */

mb_errno_t mb_scmi_validate_reply(const uint32_t *MB_NULLABLE words, size_t max_words,
                                  uint32_t expected_hdr, uint32_t rlen_bytes,
                                  mb_scmi_reply_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    /* Minimum valid SCMI response: 4-byte header + 4-byte status = 8 bytes. */
    if (words == nullptr || max_words < 2U || rlen_bytes < 8U || (rlen_bytes & 3U) != 0U) {
        return MB_EPROTO;
    }
    size_t total_words = (size_t)(rlen_bytes / 4U);
    if (total_words > max_words || total_words > 10U) {
        return MB_EPROTO;
    }
    /* Header must match message_id (bits 7:0), protocol_id (bits 17:10), token (bits 27:18). */
    constexpr uint32_t k_hdr_mask = 0x0ffffcffU;
    if ((words[0] & k_hdr_mask) != (expected_hdr & k_hdr_mask)) {
        return MB_EPROTO;
    }
    out->header = words[0];
    out->status = (int32_t)words[1];
    out->payload_words = total_words - 2U;
    for (size_t i = 0U; i < out->payload_words && i < 8U; i++) {
        out->payload[i] = words[2U + i];
    }
    if (out->status == 0) {
        return MB_OK;
    }
    if (out->status == -1 /* NOT_SUPPORTED */) {
        return MB_EOPNOTSUPP;
    }
    if (out->status == -2 /* INVALID_PARAMETERS */) {
        return MB_EINVAL;
    }
    if (out->status == -3 /* DENIED */) {
        return MB_EACCES;
    }
    if (out->status == -4 /* NOT_FOUND */) {
        return MB_ENOENT;
    }
    if (out->status == -5 /* OUT_OF_RANGE */) {
        return MB_ERANGE;
    }
    if (out->status == -6 /* BUSY */) {
        return MB_EBUSY;
    }
    return MB_EIO;
}

mb_errno_t mb_scmi_decode_u32(const mb_scmi_reply_t *MB_NONNULL rep, size_t idx,
                              uint32_t *MB_NONNULL out) {
    if (idx >= rep->payload_words) {
        return MB_EPROTO;
    }
    *out = rep->payload[idx];
    return MB_OK;
}

mb_errno_t mb_scmi_decode_u64(const mb_scmi_reply_t *MB_NONNULL rep, size_t idx,
                              uint64_t *MB_NONNULL out) {
    if (idx + 1U >= rep->payload_words) {
        return MB_EPROTO;
    }
    *out = (uint64_t)rep->payload[idx] | ((uint64_t)rep->payload[idx + 1U] << 32);
    return MB_OK;
}

mb_errno_t mb_scmi_decode_sensor_mc(const mb_scmi_reply_t *MB_NONNULL rep,
                                    int32_t *MB_NONNULL out_mc) {
    uint64_t raw = 0ULL;
    mb_errno_t err = mb_scmi_decode_u64(rep, 0U, &raw);
    if (mb_is_err(err)) {
        return err;
    }
    int64_t val = (int64_t)raw;
    /* Reject physically impossible sensor readings (<-40 C or >150 C). */
    if (val < -40000LL || val > 150000LL) {
        return MB_ERANGE;
    }
    *out_mc = (int32_t)val;
    return MB_OK;
}

/* =========================================================================
 * Performance Domains & Unified Thermal Budget Controller
 * ========================================================================= */

const char *MB_NONNULL mb_thermal_state_name(enum mb_thermal_state st) {
    switch (st) {
    case MB_THERM_NORMAL:
        return "NORMAL";
    case MB_THERM_PASSIVE:
        return "PASSIVE";
    case MB_THERM_HOT:
        return "HOT";
    case MB_THERM_CRITICAL:
        return "CRITICAL";
    }
    return "UNKNOWN";
}

void mb_perf_domain_init(mb_perf_domain_t *MB_NONNULL dom, const char *MB_NONNULL name,
                         enum mb_engine_kind kind, uint16_t island_id, uint32_t scmi_perf_id,
                         uint32_t weight, const mb_opp_t *MB_NONNULL opps, uint8_t opp_count) {
    memset(dom, 0, sizeof(*dom));
    dom->used = true;
    copy_label(dom->name, sizeof(dom->name), name);
    dom->kind = kind;
    dom->island_id = island_id;
    dom->scmi_perf_id = scmi_perf_id;
    dom->weight = (weight == 0U) ? 100U : weight;
    uint8_t n = (opp_count > MB_MAX_OPPS) ? (uint8_t)MB_MAX_OPPS : opp_count;
    dom->opp_count = n;
    for (uint8_t i = 0U; i < n; i++) {
        dom->opps[i] = opps[i];
    }
    if (n > 0U) {
        dom->user_min_khz = opps[0].freq_khz;
        dom->user_max_khz = opps[n - 1U].freq_khz;
        dom->budget_mw = opps[n - 1U].power_mw;
        dom->cur_opp = (uint8_t)(n - 1U);
        dom->cur_freq_khz = opps[n - 1U].freq_khz;
        dom->cur_power_mw = opps[n - 1U].power_mw;
        dom->cur_capacity = opps[n - 1U].capacity;
    }
}

uint8_t mb_perf_domain_select_opp(mb_perf_domain_t *MB_NONNULL dom, bool thermally_clamped) {
    if (!dom->used || dom->opp_count == 0U) {
        return 0U;
    }
    uint32_t min_f = dom->opps[0].freq_khz;
    uint32_t max_f = dom->opps[dom->opp_count - 1U].freq_khz;

    /* Compute demand-driven target frequency across [min_f, max_f]. */
    uint32_t dem = (dom->demand_pct > 100U) ? 100U : (uint32_t)dom->demand_pct;
    uint32_t span = (max_f >= min_f) ? (max_f - min_f) : 0U;
    uint32_t target_f = min_f + (uint32_t)(((uint64_t)span * dem) / 100ULL);

    if (dom->user_min_khz > target_f) {
        target_f = dom->user_min_khz;
    }
    if (dom->user_max_khz > 0U && target_f > dom->user_max_khz) {
        target_f = dom->user_max_khz;
    }

    /* Choose lowest OPP >= target_f that respects user_max_khz. */
    uint8_t chosen = 0U;
    for (uint8_t i = 0U; i < dom->opp_count; i++) {
        if (dom->user_max_khz > 0U && dom->opps[i].freq_khz > dom->user_max_khz && i > 0U) {
            break;
        }
        chosen = i;
        if (dom->opps[i].freq_khz >= target_f) {
            break;
        }
    }

    /* Hard thermal power-budget ceiling always overrides demand and user_min! */
    if (thermally_clamped) {
        chosen = 0U;
    } else {
        while (chosen > 0U && dom->opps[chosen].power_mw > dom->budget_mw) {
            chosen--;
        }
    }

    dom->cur_opp = chosen;
    dom->cur_freq_khz = dom->opps[chosen].freq_khz;
    dom->cur_power_mw = dom->opps[chosen].power_mw;
    dom->cur_capacity = dom->opps[chosen].capacity;
    return chosen;
}

void mb_thermal_group_init(mb_thermal_group_t *MB_NONNULL grp, const char *MB_NONNULL name,
                           int32_t passive_mc, int32_t hot_mc, int32_t critical_mc,
                           uint32_t sustainable_mw, uint32_t min_mw, uint32_t max_mw) {
    memset(grp, 0, sizeof(*grp));
    copy_label(grp->name, sizeof(grp->name), name);
    grp->passive_mc = passive_mc;
    grp->hot_mc = (hot_mc > passive_mc) ? hot_mc : (passive_mc + 10000);
    grp->critical_mc = (critical_mc > grp->hot_mc) ? critical_mc : (grp->hot_mc + 10000);
    grp->fan_on_mc = (passive_mc > 20000) ? (passive_mc - 20000) : 45000;
    grp->hysteresis_mc = 2000;

    grp->min_budget_mw = (min_mw == 0U) ? 1000U : min_mw;
    grp->sustainable_mw =
        (sustainable_mw < grp->min_budget_mw) ? grp->min_budget_mw : sustainable_mw;
    grp->max_budget_mw = (max_mw < grp->sustainable_mw) ? grp->sustainable_mw : max_mw;

    /* Integer PID gains: ~500 mW per °C proportional, 50 mW integral, 100 mW derivative. */
    grp->kp = 500;
    grp->ki = 50;
    grp->kd = 100;

    grp->state = MB_THERM_NORMAL;
    grp->group_budget_mw = grp->sustainable_mw;
    grp->poll_interval_ms = 500U;
}

mb_errno_t mb_thermal_group_add_sensor(mb_thermal_group_t *MB_NONNULL grp,
                                       const char *MB_NONNULL name, uint32_t scmi_sensor_id,
                                       int32_t initial_mc, uint8_t *MB_NULLABLE out_idx) {
    if (grp->sensor_count >= MB_MAX_GROUP_SENSORS) {
        return MB_ENOSPC;
    }
    uint8_t idx = grp->sensor_count++;
    mb_thermal_sensor_t *s = &grp->sensors[idx];
    memset(s, 0, sizeof(*s));
    s->used = true;
    copy_label(s->name, sizeof(s->name), name);
    s->scmi_sensor_id = scmi_sensor_id;
    s->temp_mc = initial_mc;
    if (out_idx != nullptr) {
        *out_idx = idx;
    }
    return MB_OK;
}

mb_errno_t mb_thermal_group_add_domain(mb_thermal_group_t *MB_NONNULL grp,
                                       const mb_perf_domain_t *MB_NONNULL dom,
                                       uint8_t *MB_NULLABLE out_idx) {
    if (grp->domain_count >= MB_MAX_GROUP_DOMAINS) {
        return MB_ENOSPC;
    }
    uint8_t idx = grp->domain_count++;
    grp->domains[idx] = *dom;
    grp->domains[idx].used = true;
    if (out_idx != nullptr) {
        *out_idx = idx;
    }
    return MB_OK;
}

mb_errno_t mb_thermal_group_update_sensor(mb_thermal_group_t *MB_NONNULL grp, uint8_t idx,
                                          int32_t temp_mc, bool read_ok) {
    if (idx >= grp->sensor_count || !grp->sensors[idx].used) {
        return MB_ENOENT;
    }
    mb_thermal_sensor_t *s = &grp->sensors[idx];
    if (!read_ok || temp_mc < -40000 || temp_mc > 150000) {
        s->faulted = true;
        if (s->fault_streak < 255U) {
            s->fault_streak++;
        }
        return MB_EIO;
    }
    s->temp_mc = temp_mc;
    s->faulted = false;
    s->fault_streak = 0U;
    return MB_OK;
}

void mb_thermal_group_set_demand(mb_thermal_group_t *MB_NONNULL grp, uint8_t dom_idx,
                                 uint8_t demand_pct) {
    if (dom_idx >= grp->domain_count || !grp->domains[dom_idx].used) {
        return;
    }
    grp->domains[dom_idx].demand_pct = (demand_pct > 100U) ? 100U : demand_pct;
}

void mb_thermal_group_set_user_limit(mb_thermal_group_t *MB_NONNULL grp, uint8_t dom_idx,
                                     uint32_t min_khz, uint32_t max_khz) {
    if (dom_idx >= grp->domain_count || !grp->domains[dom_idx].used) {
        return;
    }
    mb_perf_domain_t *d = &grp->domains[dom_idx];
    if (min_khz > 0U) {
        d->user_min_khz = min_khz;
    }
    if (max_khz > 0U) {
        d->user_max_khz = max_khz;
    }
    if (d->user_min_khz > d->user_max_khz && d->user_max_khz > 0U) {
        d->user_min_khz = d->user_max_khz;
    }
}

void mb_thermal_group_reset_emergency(mb_thermal_group_t *MB_NONNULL grp) {
    grp->emergency_shutdown = false;
    grp->state = MB_THERM_NORMAL;
    grp->integral_mc = 0;
}

static bool domain_island_is_off(const mb_island_mgr_t *MB_NULLABLE islands, uint16_t island_id) {
    if (islands == nullptr || island_id == MB_ISLAND_NONE || island_id >= islands->count) {
        return false;
    }
    enum mb_island_state st = islands->islands[island_id].state;
    return (st == MB_ISLAND_OFF || st == MB_ISLAND_FAILED);
}

void mb_thermal_group_step(mb_thermal_group_t *MB_NONNULL grp,
                           const mb_island_mgr_t *MB_NULLABLE islands) {
    /* 1. Aggregate peak sensor temperature & check faults. */
    int32_t peak = -40000;
    bool have_valid = false;
    bool sensor_fault = false;
    for (uint8_t i = 0U; i < grp->sensor_count; i++) {
        const mb_thermal_sensor_t *s = &grp->sensors[i];
        if (!s->used) {
            continue;
        }
        if (s->faulted) {
            sensor_fault = true;
            continue;
        }
        if (!have_valid || s->temp_mc > peak) {
            peak = s->temp_mc;
            have_valid = true;
        }
    }
    if (!have_valid) {
        peak = grp->hot_mc;
        sensor_fault = true;
    }
    grp->any_sensor_fault = sensor_fault;
    grp->prev_temp_mc = grp->peak_temp_mc;
    grp->peak_temp_mc = peak;

    /* 2. Latched critical emergency trip — never relaxed automatically! */
    if (grp->emergency_shutdown || peak >= grp->critical_mc) {
        if (!grp->emergency_shutdown) {
            grp->trip_count++;
        }
        grp->emergency_shutdown = true;
        grp->state = MB_THERM_CRITICAL;
        grp->group_budget_mw = grp->min_budget_mw;
        grp->fan_pct = 100U;
        grp->poll_interval_ms = 25U;
        uint32_t alloc_sum = 0U;
        for (uint8_t i = 0U; i < grp->domain_count; i++) {
            mb_perf_domain_t *d = &grp->domains[i];
            if (!d->used || d->opp_count == 0U) {
                continue;
            }
            d->budget_mw = d->opps[0].power_mw;
            (void)mb_perf_domain_select_opp(d, true);
            if (!domain_island_is_off(islands, d->island_id)) {
                alloc_sum += d->cur_power_mw;
            }
        }
        grp->allocated_mw = alloc_sum;
        return;
    }

    /* 3. State classification with hysteresis & adaptive poll interval. */
    enum mb_thermal_state prev_st = grp->state;
    if (sensor_fault || peak >= grp->hot_mc) {
        grp->state = MB_THERM_HOT;
        if (prev_st != MB_THERM_HOT) {
            grp->trip_count++;
        }
        grp->poll_interval_ms = 25U;
    } else if (peak >= grp->passive_mc ||
               (prev_st >= MB_THERM_PASSIVE && peak >= grp->passive_mc - grp->hysteresis_mc)) {
        grp->state = MB_THERM_PASSIVE;
        if (prev_st == MB_THERM_NORMAL) {
            grp->trip_count++;
        }
        grp->poll_interval_ms = 25U;
    } else {
        grp->state = MB_THERM_NORMAL;
        grp->poll_interval_ms = (peak >= grp->passive_mc - 10000) ? 100U : 500U;
    }

    /* 4. Integer PID controller -> group power budget in mW. */
    if (grp->state == MB_THERM_HOT) {
        grp->group_budget_mw = grp->min_budget_mw;
        grp->fan_pct = 100U;
    } else {
        int32_t err_mc = grp->passive_mc - peak; /* positive when cool */
        int64_t new_int = (int64_t)grp->integral_mc + (int64_t)err_mc;
        if (new_int > 200000LL) {
            new_int = 200000LL;
        } else if (new_int < -200000LL) {
            new_int = -200000LL;
        }
        grp->integral_mc = (int32_t)new_int;

        int32_t deriv_mc = grp->prev_temp_mc - peak;
        int64_t p_term = ((int64_t)grp->kp * (int64_t)err_mc) / 1000LL;
        int64_t i_term = ((int64_t)grp->ki * (int64_t)grp->integral_mc) / 10000LL;
        int64_t d_term = ((int64_t)grp->kd * (int64_t)deriv_mc) / 1000LL;
        int64_t raw_mw = (int64_t)grp->sustainable_mw + p_term + i_term + d_term;
        if (raw_mw < (int64_t)grp->min_budget_mw) {
            raw_mw = (int64_t)grp->min_budget_mw;
        } else if (raw_mw > (int64_t)grp->max_budget_mw) {
            raw_mw = (int64_t)grp->max_budget_mw;
        }
        grp->group_budget_mw = (uint32_t)raw_mw;

        /* Fan curve with hysteresis: 0% below fan_on_mc, linear to 100% at hot_mc. */
        if (peak <= grp->fan_on_mc - grp->hysteresis_mc) {
            grp->fan_pct = 0U;
        } else if (peak >= grp->hot_mc) {
            grp->fan_pct = 100U;
        } else if (peak >= grp->fan_on_mc) {
            int32_t num = peak - grp->fan_on_mc;
            int32_t den = grp->hot_mc - grp->fan_on_mc;
            uint32_t pct = (den > 0) ? (uint32_t)(((int64_t)num * 100LL) / (int64_t)den) : 100U;
            if (pct > 100U) {
                pct = 100U;
            }
            if (pct < 15U) {
                pct = 15U;
            }
            grp->fan_pct = (uint8_t)pct;
        }
    }

    /* 5. Divide group_budget_mw strictly across active engines by demand * weight. */
    uint32_t req_mw[MB_MAX_GROUP_DOMAINS] = {};
    uint32_t floor_mw[MB_MAX_GROUP_DOMAINS] = {};
    uint64_t score[MB_MAX_GROUP_DOMAINS] = {};
    uint32_t total_req = 0U;
    uint32_t total_floor = 0U;
    uint64_t total_score = 0ULL;

    for (uint8_t i = 0U; i < grp->domain_count; i++) {
        mb_perf_domain_t *d = &grp->domains[i];
        if (!d->used || d->opp_count == 0U || domain_island_is_off(islands, d->island_id)) {
            d->budget_mw = 0U;
            if (d->used && d->opp_count > 0U) {
                (void)mb_perf_domain_select_opp(d, true);
                d->cur_power_mw = 0U;
            }
            continue;
        }
        uint32_t max_p = d->opps[d->opp_count - 1U].power_mw;
        uint32_t min_p = d->opps[0].power_mw;
        uint32_t dem = (d->demand_pct > 100U) ? 100U : (uint32_t)d->demand_pct;
        uint32_t r = min_p + (uint32_t)(((uint64_t)(max_p - min_p) * dem) / 100ULL);
        req_mw[i] = r;
        floor_mw[i] = min_p;
        total_req += r;
        total_floor += min_p;
        if (r > min_p) {
            score[i] = (uint64_t)(r - min_p) * (uint64_t)d->weight;
            total_score += score[i];
        }
    }

    uint32_t budget = grp->group_budget_mw;
    uint32_t granted_sum = 0U;
    if (total_req <= budget) {
        for (uint8_t i = 0U; i < grp->domain_count; i++) {
            mb_perf_domain_t *d = &grp->domains[i];
            if (!d->used || d->opp_count == 0U || req_mw[i] == 0U) {
                continue;
            }
            d->budget_mw = req_mw[i];
            (void)mb_perf_domain_select_opp(d, false);
            granted_sum += d->cur_power_mw;
        }
    } else if (budget <= total_floor) {
        /* Extreme budget squeeze: clamp everyone to OPP 0 (or scale floor). */
        for (uint8_t i = 0U; i < grp->domain_count; i++) {
            mb_perf_domain_t *d = &grp->domains[i];
            if (!d->used || d->opp_count == 0U || req_mw[i] == 0U) {
                continue;
            }
            uint32_t share = (total_floor > 0U)
                                 ? (uint32_t)(((uint64_t)budget * floor_mw[i]) / total_floor)
                                 : 0U;
            d->budget_mw = share;
            (void)mb_perf_domain_select_opp(d, true);
            granted_sum += d->cur_power_mw;
        }
    } else {
        uint32_t extra = budget - total_floor;
        uint32_t used_extra = 0U;
        for (uint8_t i = 0U; i < grp->domain_count; i++) {
            mb_perf_domain_t *d = &grp->domains[i];
            if (!d->used || d->opp_count == 0U || req_mw[i] == 0U) {
                continue;
            }
            uint32_t add = 0U;
            if (total_score > 0ULL && score[i] > 0ULL) {
                add = (uint32_t)((score[i] * (uint64_t)extra) / total_score);
                uint32_t max_add = req_mw[i] - floor_mw[i];
                if (add > max_add) {
                    add = max_add;
                }
                if (used_extra + add > extra) {
                    add = extra - used_extra;
                }
                used_extra += add;
            }
            d->budget_mw = floor_mw[i] + add;
            (void)mb_perf_domain_select_opp(d, false);
            granted_sum += d->cur_power_mw;
        }
    }

    grp->allocated_mw = granted_sum;
}
