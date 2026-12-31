/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Machine graph construction helpers, phandle/GSI edge resolution, cycle &
 * dangling-reference detection, MMIO overlap checks, and topological start order.
 */

#include <machine/graph.h>
#include <mb/log.h>
#include <mb/mem.h>

static void copy_str(char *MB_NONNULL dst, size_t cap, const char *MB_NULLABLE src) {
    if (cap == 0U) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t n = strnlen(src, cap - 1U);
    if (n > 0U) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

void mb_graph_init(mb_graph_t *MB_NONNULL g) {
    memset(g, 0, sizeof(*g));
    g->console_block = MB_BLOCK_NONE;
}

uint16_t mb_graph_add_block(mb_graph_t *MB_NONNULL g, enum mb_block_kind kind, uint8_t sub_model,
                            const char *MB_NONNULL name, const char *MB_NULLABLE compat) {
    if (g->block_count >= MB_GRAPH_MAX_BLOCKS) {
        return MB_BLOCK_NONE;
    }
    uint16_t id = g->block_count++;
    mb_block_t *b = &g->blocks[id];
    memset(b, 0, sizeof(*b));
    b->id = id;
    b->kind = kind;
    b->state = MB_START_OK;
    b->sub_model = sub_model;
    b->first_range = g->range_count;
    b->first_edge = g->edge_count;
    copy_str(b->name, sizeof(b->name), name);
    copy_str(b->compat, sizeof(b->compat), compat);
    return id;
}

bool mb_graph_add_range(mb_graph_t *MB_NONNULL g, uint16_t blk_id, mb_reg_range_t range) {
    if (blk_id >= g->block_count || g->range_count >= MB_GRAPH_MAX_RANGES) {
        return false;
    }
    mb_block_t *b = &g->blocks[blk_id];
    if (b->range_count == 0U) {
        b->first_range = g->range_count;
    } else if ((uint32_t)b->first_range + (uint32_t)b->range_count != (uint32_t)g->range_count) {
        /* Ranges for a block must be contiguous; reject out-of-order append. */
        return false;
    }
    g->ranges[g->range_count++] = range;
    b->range_count++;
    return true;
}

bool mb_graph_add_edge(mb_graph_t *MB_NONNULL g, mb_edge_t edge) {
    if (edge.from_block >= g->block_count || g->edge_count >= MB_GRAPH_MAX_EDGES) {
        return false;
    }
    g->edges[g->edge_count++] = edge;
    return true;
}

bool mb_graph_add_cpu(mb_graph_t *MB_NONNULL g, mb_cpu_desc_t cpu) {
    for (uint16_t i = 0; i < g->cpu_count; i++) {
        if (g->cpus[i].hw_id == cpu.hw_id) {
            if (cpu.is_boot_cpu) {
                g->cpus[i].is_boot_cpu = true;
            }
            return true;
        }
    }
    if (g->cpu_count >= MB_GRAPH_MAX_CPUS) {
        return false;
    }
    g->cpus[g->cpu_count++] = cpu;
    return true;
}

const mb_block_t *MB_NULLABLE mb_graph_find_first(const mb_graph_t *MB_NONNULL g,
                                                  enum mb_block_kind kind, uint8_t sub_model) {
    for (uint16_t i = 0; i < g->block_count; i++) {
        const mb_block_t *b = &g->blocks[i];
        if (b->state != MB_START_OK) {
            continue;
        }
        if (b->kind == kind && (sub_model == 0U || b->sub_model == sub_model)) {
            return b;
        }
    }
    return nullptr;
}

const mb_reg_range_t *MB_NULLABLE mb_graph_block_range(const mb_graph_t *MB_NONNULL g,
                                                       const mb_block_t *MB_NONNULL blk,
                                                       size_t idx) {
    if (idx >= blk->range_count) {
        return nullptr;
    }
    uint32_t pos = (uint32_t)blk->first_range + (uint32_t)idx;
    if (pos >= g->range_count) {
        return nullptr;
    }
    return &g->ranges[pos];
}

static uint16_t find_by_phandle(const mb_graph_t *MB_NONNULL g, uint32_t phandle) {
    if (phandle == 0U) {
        return MB_BLOCK_NONE;
    }
    for (uint16_t i = 0; i < g->block_count; i++) {
        if (g->blocks[i].phandle == phandle) {
            return i;
        }
    }
    return MB_BLOCK_NONE;
}

/* Deterministic priority class so providers precede consumers even without explicit edges. */
static uint8_t block_tier(enum mb_block_kind kind) {
    switch (kind) {
    case MB_BLK_CLOCK:
    case MB_BLK_CACHE:
        return 0U;
    case MB_BLK_PEER:
        return 1U;
    case MB_BLK_INTC:
        return 2U;
    case MB_BLK_TIMER:
        return 3U;
    case MB_BLK_UART:
        return 4U;
    case MB_BLK_CPU:
        return 5U;
    case MB_BLK_IOMMU:
        return 6U;
    case MB_BLK_BUS:
        return 6U;
    case MB_BLK_PCI_HOST:
        return 7U;
    case MB_BLK_I2C:
    case MB_BLK_GPIO:
    case MB_BLK_SDHCI:
    case MB_BLK_RESET:
    case MB_BLK_POWER:
    case MB_BLK_GPU:
    case MB_BLK_NIC:
    case MB_BLK_USB:
    case MB_BLK_SENSOR:
        return 7U;
    case MB_BLK_UNKNOWN:
        return 8U;
    }
    return 8U;
}

static void check_mmio_overlaps(mb_graph_t *MB_NONNULL g) {
    g->overlap_count = 0U;
    for (uint16_t a = 0; a < g->block_count; a++) {
        const mb_block_t *ba = &g->blocks[a];
        if (ba->state == MB_START_DISABLED || ba->kind == MB_BLK_BUS) {
            continue;
        }
        for (uint16_t ra = 0; ra < ba->range_count; ra++) {
            mb_reg_range_t r1 = g->ranges[ba->first_range + ra];
            if (r1.size == 0U) {
                continue;
            }
            uint64_t end1 = r1.base + r1.size;
            if (end1 < r1.base) {
                continue;
            }
            for (uint16_t b = (uint16_t)(a + 1U); b < g->block_count; b++) {
                const mb_block_t *bb = &g->blocks[b];
                if (bb->state == MB_START_DISABLED || bb->kind == MB_BLK_BUS) {
                    continue;
                }
                for (uint16_t rb = 0; rb < bb->range_count; rb++) {
                    mb_reg_range_t r2 = g->ranges[bb->first_range + rb];
                    if (r2.size == 0U || r1.is_io_port != r2.is_io_port) {
                        continue;
                    }
                    uint64_t end2 = r2.base + r2.size;
                    if (end2 < r2.base) {
                        continue;
                    }
                    if (r1.base < end2 && r2.base < end1) {
                        g->overlap_count++;
                    }
                }
            }
        }
    }
}

void mb_graph_resolve(mb_graph_t *MB_NONNULL g) {
    g->dangling_count = 0U;
    g->cycle_count = 0U;
    g->start_count = 0U;

    /* 1. Resolve phandle edges and detect dangling references. */
    for (uint16_t i = 0; i < g->edge_count; i++) {
        mb_edge_t *e = &g->edges[i];
        if (e->from_block >= g->block_count) {
            continue;
        }
        if (g->blocks[e->from_block].state == MB_START_DISABLED) {
            continue;
        }
        if (!e->resolved && e->target_phandle != 0U) {
            uint16_t tgt = find_by_phandle(g, e->target_phandle);
            if (tgt != MB_BLOCK_NONE) {
                e->to_block = tgt;
                e->resolved = true;
            }
        }
        if (!e->resolved || e->to_block >= g->block_count) {
            g->dangling_count++;
            g->blocks[e->from_block].state = MB_START_WRONG;
        } else if (g->blocks[e->to_block].state == MB_START_DISABLED) {
            g->dangling_count++;
            g->blocks[e->from_block].state = MB_START_WRONG;
        }
    }

    /* 2. Check MMIO/I/O-port range overlaps. */
    check_mmio_overlaps(g);

    /* 3. Compute Kahn topological sort: edge (from -> to) means `from` depends on `to`. */
    uint16_t indeg[MB_GRAPH_MAX_BLOCKS] = {};
    bool active[MB_GRAPH_MAX_BLOCKS] = {};
    bool done[MB_GRAPH_MAX_BLOCKS] = {};

    for (uint16_t i = 0; i < g->block_count; i++) {
        active[i] = (g->blocks[i].state == MB_START_OK);
    }

    for (uint16_t i = 0; i < g->edge_count; i++) {
        const mb_edge_t *e = &g->edges[i];
        if (!e->resolved || e->from_block >= g->block_count || e->to_block >= g->block_count) {
            continue;
        }
        if (!active[e->from_block] || !active[e->to_block]) {
            continue;
        }
        /* Interrupt controller self-reference is normal in FDT; ignore self-edge. */
        if (e->from_block == e->to_block && g->blocks[e->from_block].kind == MB_BLK_INTC) {
            continue;
        }
        indeg[e->from_block]++;
    }

    for (uint16_t step = 0; step < g->block_count; step++) {
        uint16_t best = MB_BLOCK_NONE;
        uint8_t best_tier = 255U;
        for (uint16_t i = 0; i < g->block_count; i++) {
            if (!active[i] || done[i] || indeg[i] != 0U) {
                continue;
            }
            uint8_t t = block_tier(g->blocks[i].kind);
            if (best == MB_BLOCK_NONE || t < best_tier) {
                best = i;
                best_tier = t;
            }
        }
        if (best == MB_BLOCK_NONE) {
            break;
        }
        done[best] = true;
        g->start_order[g->start_count++] = best;
        for (uint16_t i = 0; i < g->edge_count; i++) {
            const mb_edge_t *e = &g->edges[i];
            if (!e->resolved || e->to_block != best) {
                continue;
            }
            if (e->from_block == e->to_block && g->blocks[e->from_block].kind == MB_BLK_INTC) {
                continue;
            }
            if (active[e->from_block] && indeg[e->from_block] > 0U) {
                indeg[e->from_block]--;
            }
        }
    }

    /* Any remaining active block with non-zero in-degree is part of a dependency cycle. */
    for (uint16_t i = 0; i < g->block_count; i++) {
        if (active[i] && !done[i]) {
            g->blocks[i].state = MB_START_WRONG;
            g->cycle_count++;
        }
    }

    /* Ensure boot CPU is marked even if firmware did not distinguish it. */
    if (g->cpu_count > 0U) {
        bool any_boot = false;
        for (uint16_t i = 0; i < g->cpu_count; i++) {
            if (g->cpus[i].hw_id == g->boot_hw_cpu_id) {
                g->cpus[i].is_boot_cpu = true;
                any_boot = true;
            }
        }
        if (!any_boot) {
            g->cpus[0].is_boot_cpu = true;
        }
    }

    /* Pick console block if not already selected by SPCR / stdout-path. */
    if (g->console_block == MB_BLOCK_NONE || g->console_block >= g->block_count ||
        g->blocks[g->console_block].state != MB_START_OK) {
        const mb_block_t *u = mb_graph_find_first(g, MB_BLK_UART, MB_UART_NONE);
        g->console_block = (u != nullptr) ? u->id : MB_BLOCK_NONE;
    }
}

void mb_graph_dump(const mb_graph_t *MB_NONNULL g) {
    mb_logf("  machine: src=%s id='%s' cpus=%u blocks=%u start=%u overlaps=%u dangling=%u "
            "cycles=%u\n",
            g->from_acpi ? "ACPI" : "FDT", g->machine_id, (unsigned int)g->cpu_count,
            (unsigned int)g->block_count, (unsigned int)g->start_count,
            (unsigned int)g->overlap_count, (unsigned int)g->dangling_count,
            (unsigned int)g->cycle_count);
    for (uint16_t s = 0; s < g->start_count; s++) {
        const mb_block_t *b = &g->blocks[g->start_order[s]];
        if (b->kind == MB_BLK_CPU || b->kind == MB_BLK_BUS || b->kind == MB_BLK_UNKNOWN) {
            continue;
        }
        uint64_t base = 0ULL;
        uint64_t sz = 0ULL;
        if (b->range_count > 0U) {
            base = g->ranges[b->first_range].base;
            sz = g->ranges[b->first_range].size;
        }
        mb_logf("    [%u] %s kind=%u model=%u base=0x%llx size=0x%llx freq=%llu\n",
                (unsigned int)b->id, b->name, (unsigned int)b->kind, (unsigned int)b->sub_model,
                (unsigned long long)base, (unsigned long long)sz, (unsigned long long)b->freq_hz);
    }
}
