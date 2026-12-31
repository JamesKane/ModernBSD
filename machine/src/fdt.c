/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 Flattened Devicetree (FDT v17) parser and allocation-free
 * reserved-memory walker. Zero raw-boundary lines (docs/lld/machine-graph.md).
 */

#include <lib/dma_safety.h>
#include <machine/graph.h>
#include <mb/mem.h>

constexpr uint32_t FDT_MAGIC = 0xd00dfeedU;
constexpr uint32_t FDT_BEGIN_NODE = 1U;
constexpr uint32_t FDT_END_NODE = 2U;
constexpr uint32_t FDT_PROP = 3U;
constexpr uint32_t FDT_NOP = 4U;
constexpr uint32_t FDT_END = 9U;
constexpr size_t FDT_MAX_TOTAL_SIZE = 2U * 1024U * 1024U;
constexpr size_t FDT_MAX_DEPTH = 32U;
constexpr int PARSE_MAX_DEPTH = 12;

static uint32_t read_be32(const uint8_t *MB_NONNULL p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t read_be64(const uint8_t *MB_NONNULL p) {
    return ((uint64_t)read_be32(p) << 32) | (uint64_t)read_be32(p + 4);
}

typedef struct {
    const uint8_t *MB_NONNULL data;
    size_t size;
    uint32_t off_struct;
    uint32_t size_struct;
    uint32_t off_strings;
    uint32_t size_strings;
    uint32_t off_memrsv;
} fdt_hdr_t;

static mb_errno_t fdt_parse_header(mb_span_t dtb, fdt_hdr_t *MB_NONNULL out) {
    if (dtb.ptr == nullptr || dtb.len < 40U) {
        return MB_EINVAL;
    }
    const uint8_t *b = (const uint8_t *)dtb.ptr;
    if (read_be32(b + 0) != FDT_MAGIC) {
        return MB_EINVAL;
    }
    uint32_t totalsize = read_be32(b + 4);
    uint32_t off_struct = read_be32(b + 8);
    uint32_t off_strings = read_be32(b + 12);
    uint32_t off_memrsv = read_be32(b + 16);
    uint32_t version = read_be32(b + 20);
    uint32_t last_comp = read_be32(b + 24);
    uint32_t size_strings = read_be32(b + 32);
    uint32_t size_struct = read_be32(b + 36);

    if (totalsize < 40U || totalsize > FDT_MAX_TOTAL_SIZE || totalsize > dtb.len) {
        return MB_EINVAL;
    }
    if (version < 16U || last_comp > 17U) {
        return MB_EINVAL;
    }
    if (off_struct > totalsize || size_struct > totalsize - off_struct || (off_struct & 3U) != 0U) {
        return MB_EINVAL;
    }
    if (off_strings > totalsize || size_strings > totalsize - off_strings) {
        return MB_EINVAL;
    }
    if (off_memrsv > totalsize || (off_memrsv & 7U) != 0U) {
        return MB_EINVAL;
    }
    *out = (fdt_hdr_t){
        .data = b,
        .size = totalsize,
        .off_struct = off_struct,
        .size_struct = size_struct,
        .off_strings = off_strings,
        .size_strings = size_strings,
        .off_memrsv = off_memrsv,
    };
    return MB_OK;
}

static const char *MB_NULLABLE fdt_string(const fdt_hdr_t *MB_NONNULL h, uint32_t off) {
    if (off >= h->size_strings) {
        return nullptr;
    }
    const uint8_t *s = h->data + h->off_strings + off;
    size_t avail = h->size_strings - off;
    for (size_t i = 0; i < avail; i++) {
        if (s[i] == 0U) {
            return (const char *)s;
        }
    }
    return nullptr;
}

static bool fdt_next_name(const fdt_hdr_t *MB_NONNULL h, size_t *MB_NONNULL pos,
                          const char *MB_NULLABLE *MB_NONNULL name_out) {
    size_t p = *pos;
    size_t end = (size_t)h->off_struct + h->size_struct;
    if (p >= end) {
        return false;
    }
    size_t start = p;
    while (p < end && h->data[p] != 0U) {
        p++;
    }
    if (p >= end) {
        return false;
    }
    *name_out = (const char *)(h->data + start);
    p++; /* NUL */
    p = (p + 3U) & ~3U;
    if (p > end) {
        return false;
    }
    *pos = p;
    return true;
}

static bool fdt_read_cells(const uint8_t *MB_NONNULL p, size_t len, uint32_t cells,
                           uint64_t *MB_NONNULL out) {
    if (cells == 0U || cells > 2U || len < (size_t)cells * 4U) {
        return false;
    }
    if (cells == 1U) {
        *out = read_be32(p);
    } else {
        *out = read_be64(p);
    }
    return true;
}

mb_errno_t mb_fdt_reserved_memory(mb_span_t dtb, mb_fdt_rsv_cb_t MB_NONNULL cb,
                                  void *MB_NULLABLE ctx) {
    fdt_hdr_t h;
    mb_errno_t err = fdt_parse_header(dtb, &h);
    if (mb_is_err(err)) {
        return err;
    }

    /* 1. Memory reservation block */
    size_t rpos = h.off_memrsv;
    while (rpos + 16U <= h.size) {
        uint64_t addr = read_be64(h.data + rpos);
        uint64_t sz = read_be64(h.data + rpos + 8U);
        rpos += 16U;
        if (addr == 0ULL && sz == 0ULL) {
            break;
        }
        if (sz > 0ULL) {
            cb(addr, sz, true, ctx);
        }
    }

    /* 2. Walk /reserved-memory children */
    size_t pos = h.off_struct;
    size_t end = (size_t)h.off_struct + h.size_struct;
    int depth = 0;
    uint32_t acells[FDT_MAX_DEPTH] = {};
    uint32_t scells[FDT_MAX_DEPTH] = {};
    bool in_rsv_root = false;
    int rsv_depth = -1;
    bool cur_no_map = false;
    const uint8_t *cur_reg = nullptr;
    uint32_t cur_reg_len = 0U;

    while (pos + 4U <= end) {
        uint32_t tok = read_be32(h.data + pos);
        pos += 4U;
        if (tok == FDT_NOP) {
            continue;
        }
        if (tok == FDT_END) {
            break;
        }
        if (tok == FDT_BEGIN_NODE) {
            const char *name = nullptr;
            if (!fdt_next_name(&h, &pos, &name) || depth >= PARSE_MAX_DEPTH) {
                return MB_EINVAL;
            }
            acells[depth] = (depth > 0) ? acells[depth - 1] : 2U;
            scells[depth] = (depth > 0) ? scells[depth - 1] : 2U;
            if (depth == 1 && strcmp(name, "reserved-memory") == 0) {
                in_rsv_root = true;
                rsv_depth = depth;
            } else if (in_rsv_root && depth == rsv_depth + 1) {
                cur_no_map = false;
                cur_reg = nullptr;
                cur_reg_len = 0U;
            }
            depth++;
        } else if (tok == FDT_END_NODE) {
            if (depth <= 0) {
                return MB_EINVAL;
            }
            depth--;
            if (in_rsv_root && depth == rsv_depth + 1 && cur_reg != nullptr) {
                uint32_t ac = acells[rsv_depth];
                uint32_t sc = scells[rsv_depth];
                size_t stride = (size_t)(ac + sc) * 4U;
                if (stride > 0U && ac <= 2U && sc <= 2U) {
                    for (size_t off = 0; off + stride <= cur_reg_len; off += stride) {
                        uint64_t base = 0ULL;
                        uint64_t sz = 0ULL;
                        if (fdt_read_cells(cur_reg + off, cur_reg_len - off, ac, &base) &&
                            fdt_read_cells(cur_reg + off + (size_t)ac * 4U,
                                           cur_reg_len - off - (size_t)ac * 4U, sc, &sz) &&
                            sz > 0ULL) {
                            cb(base, sz, cur_no_map, ctx);
                        }
                    }
                }
                cur_reg = nullptr;
                cur_reg_len = 0U;
            } else if (in_rsv_root && depth == rsv_depth) {
                in_rsv_root = false;
                rsv_depth = -1;
            }
        } else if (tok == FDT_PROP) {
            if (pos + 8U > end) {
                return MB_EINVAL;
            }
            uint32_t len = read_be32(h.data + pos);
            uint32_t nameoff = read_be32(h.data + pos + 4U);
            pos += 8U;
            size_t aligned = ((size_t)len + 3U) & ~3U;
            if (aligned > end - pos) {
                return MB_EINVAL;
            }
            const uint8_t *val = h.data + pos;
            pos += aligned;
            const char *pname = fdt_string(&h, nameoff);
            if (pname == nullptr || depth <= 0) {
                return MB_EINVAL;
            }
            int d = depth - 1;
            if (strcmp(pname, "#address-cells") == 0 && len == 4U) {
                acells[d] = read_be32(val);
            } else if (strcmp(pname, "#size-cells") == 0 && len == 4U) {
                scells[d] = read_be32(val);
            } else if (in_rsv_root && d == rsv_depth + 1) {
                if (strcmp(pname, "no-map") == 0) {
                    cur_no_map = true;
                } else if (strcmp(pname, "reg") == 0) {
                    cur_reg = val;
                    cur_reg_len = len;
                }
            }
        } else {
            return MB_EINVAL;
        }
    }
    return MB_OK;
}

/* ---- Full FDT -> mb_graph_t parser ---- */

static bool compat_contains(const uint8_t *MB_NULLABLE val, uint32_t len,
                            const char *MB_NONNULL needle) {
    if (val == nullptr || len == 0U) {
        return false;
    }
    size_t nlen = strlen(needle);
    size_t i = 0U;
    while (i < len) {
        size_t start = i;
        while (i < len && val[i] != 0U) {
            i++;
        }
        if (i - start == nlen && memcmp(val + start, needle, nlen) == 0) {
            return true;
        }
        i++;
    }
    return false;
}

typedef struct {
    uint64_t child_base;
    uint64_t parent_base;
    uint64_t size;
} fdt_range_map_t;

typedef struct {
    uint32_t irq_parent;
    uint8_t addr_cells;
    uint8_t size_cells;
    uint8_t range_count;
    bool is_cpus;
    bool is_chosen;
    bool is_aliases;
    bool dma_noncoherent;
    uint64_t dma_max_addr;
    uint64_t dma_offset;
    fdt_range_map_t ranges[2];
} fdt_scope_t;

typedef struct {
    char name[32];
    char compat_first[48];
    const uint8_t *MB_NULLABLE compat_raw;
    uint32_t compat_len;
    const uint8_t *MB_NULLABLE reg_raw;
    uint32_t reg_len;
    const uint8_t *MB_NULLABLE irqs_raw;
    uint32_t irqs_len;
    const uint8_t *MB_NULLABLE method_raw;
    uint32_t method_len;
    const uint8_t *MB_NULLABLE devtype_raw;
    uint32_t devtype_len;
    const uint8_t *MB_NULLABLE isa_raw;
    uint32_t isa_len;
    const uint8_t *MB_NULLABLE isa_ext_raw;
    uint32_t isa_ext_len;
    uint32_t phandle;
    uint32_t irq_parent;
    uint32_t reg_shift;
    uint32_t cbo_block_size;
    uint16_t capacity;
    uint64_t freq_hz;
    bool disabled;
    bool is_intc;
    bool dma_noncoherent_set;
    bool dma_coherent_set;
    bool has_resets;
    bool is_m_mode_aplic;
} fdt_node_props_t;

static uint64_t translate_addr(const fdt_scope_t *MB_NONNULL scopes, int parent_depth,
                               uint64_t addr) {
    uint64_t cur = addr;
    for (int d = parent_depth; d >= 0; d--) {
        if (scopes[d].range_count == 0U) {
            continue;
        }
        for (uint8_t r = 0; r < scopes[d].range_count; r++) {
            const fdt_range_map_t *m = &scopes[d].ranges[r];
            if (cur >= m->child_base && (cur - m->child_base) < m->size) {
                uint64_t off = cur - m->child_base;
                uint64_t next = 0ULL;
                if (!ckd_add(&next, m->parent_base, off)) {
                    cur = next;
                }
                break;
            }
        }
    }
    return cur;
}

static void copy_cstr(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL src, size_t slen) {
    if (cap == 0U) {
        return;
    }
    size_t n = slen < cap - 1U ? slen : cap - 1U;
    if (n > 0U) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static bool name_matches_stdout(const char *MB_NONNULL node_name,
                                const char *MB_NONNULL stdout_path) {
    if (stdout_path[0] == '\0') {
        return false;
    }
    /* Strip trailing :options */
    size_t plen = strlen(stdout_path);
    for (size_t i = 0; i < plen; i++) {
        if (stdout_path[i] == ':') {
            plen = i;
            break;
        }
    }
    /* Match basename after last '/' */
    size_t last_slash = 0U;
    for (size_t i = 0; i < plen; i++) {
        if (stdout_path[i] == '/') {
            last_slash = i + 1U;
        }
    }
    size_t blen = plen - last_slash;
    return blen > 0U && strlen(node_name) == blen &&
           memcmp(node_name, stdout_path + last_slash, blen) == 0;
}

static void commit_fdt_node(mb_graph_t *MB_NONNULL g, const fdt_scope_t *MB_NONNULL scopes,
                            int depth, const fdt_node_props_t *MB_NONNULL n,
                            uint64_t boot_hw_cpu, uint64_t *MB_NONNULL cpu_timebase_hz,
                            bool *MB_NONNULL saw_riscv_cpu, const char *MB_NONNULL stdout_path) {
    int parent = depth - 1;
    uint32_t ac = (parent >= 0) ? scopes[parent].addr_cells : 2U;
    uint32_t sc = (parent >= 0) ? scopes[parent].size_cells : 2U;
    uint32_t iparent = (n->irq_parent != 0U) ? n->irq_parent
                                             : ((parent >= 0) ? scopes[parent].irq_parent : 0U);

    /* CPU node inside /cpus */
    if (parent >= 0 && scopes[parent].is_cpus &&
        ((n->devtype_raw != nullptr && compat_contains(n->devtype_raw, n->devtype_len, "cpu")) ||
         strncmp(n->name, "cpu@", 4U) == 0)) {
        if (n->disabled || compat_contains(n->compat_raw, n->compat_len, "sifive,s7")) {
            return; /* Skip disabled CPUs and StarFive JH7110 S7 no-MMU monitor hart 0 */
        }
        uint64_t hw_id = 0ULL;
        if (n->reg_raw != nullptr && fdt_read_cells(n->reg_raw, n->reg_len, ac, &hw_id)) {
            if (compat_contains(n->compat_raw, n->compat_len, "riscv")) {
                *saw_riscv_cpu = true;
            }
            if (n->freq_hz > 0ULL && *cpu_timebase_hz == 0ULL) {
                *cpu_timebase_hz = n->freq_hz;
            }
            uint64_t isa_bits = 0ULL;
            if (n->isa_raw != nullptr && n->isa_len > 0U) {
                isa_bits |= mb_riscv_parse_isa_str((const char *)n->isa_raw, n->isa_len);
            }
            if (n->isa_ext_raw != nullptr && n->isa_ext_len > 0U) {
                isa_bits |= mb_riscv_parse_ext_list(n->isa_ext_raw, n->isa_ext_len);
            }
            if (n->cbo_block_size > 0U && g->cbo_block_size == 0U) {
                g->cbo_block_size = n->cbo_block_size;
            }
            (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){
                                          .hw_id = hw_id,
                                          .acpi_uid = (uint32_t)hw_id,
                                          .capacity = n->capacity,
                                          .isa_features = isa_bits,
                                          .cbo_block_size = n->cbo_block_size,
                                          .can_start = true,
                                          .is_boot_cpu = (hw_id == boot_hw_cpu),
                                      });
        }
        return;
    }

    enum mb_block_kind kind = MB_BLK_UNKNOWN;
    uint8_t sub_model = 0U;
    uint32_t eff_reg_shift = n->reg_shift;

    if (compat_contains(n->compat_raw, n->compat_len, "arm,gic-v3")) {
        kind = MB_BLK_INTC;
        sub_model = MB_INTC_GICV3_DIST;
    } else if (compat_contains(n->compat_raw, n->compat_len, "riscv,plic0") ||
               compat_contains(n->compat_raw, n->compat_len, "sifive,plic-1.0.0") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-plic")) {
        kind = MB_BLK_INTC;
        sub_model = MB_INTC_PLIC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "riscv,aplic") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-aplic")) {
        if (n->is_m_mode_aplic) {
            return; /* M-mode APLIC delegates to S-mode APLIC; skip in S-mode kernel */
        }
        kind = MB_BLK_INTC;
        sub_model = MB_INTC_APLIC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "riscv,imsics") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-imsics")) {
        kind = MB_BLK_INTC;
        sub_model = MB_INTC_IMSIC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "riscv,cpu-intc")) {
        kind = MB_BLK_INTC;
        sub_model = MB_INTC_RISCV_INTC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "arm,armv8-timer") ||
               compat_contains(n->compat_raw, n->compat_len, "arm,armv7-timer")) {
        kind = MB_BLK_TIMER;
        sub_model = MB_TIMER_ARM_GENERIC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "arm,pl011")) {
        kind = MB_BLK_UART;
        sub_model = MB_UART_PL011;
    } else if (compat_contains(n->compat_raw, n->compat_len, "snps,dw-apb-uart")) {
        kind = MB_BLK_UART;
        sub_model = MB_UART_DW_APB;
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-uart") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-uart") ||
               compat_contains(n->compat_raw, n->compat_len, "intel,xscale-uart")) {
        kind = MB_BLK_UART;
        sub_model = MB_UART_XSCALE_MMIO;
        if (eff_reg_shift == 0U) {
            eff_reg_shift = 2U;
        }
    } else if (compat_contains(n->compat_raw, n->compat_len, "qcom,geni-debug-uart") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,geni-uart")) {
        kind = MB_BLK_UART;
        sub_model = MB_UART_QCOM_GENI;
    } else if (compat_contains(n->compat_raw, n->compat_len, "ns16550a") ||
               compat_contains(n->compat_raw, n->compat_len, "ns16550")) {
        kind = MB_BLK_UART;
        sub_model = MB_UART_16550_MMIO;
    } else if (compat_contains(n->compat_raw, n->compat_len, "arm,smmu-v3") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,sc8280xp-smmu-500")) {
        kind = MB_BLK_IOMMU;
        sub_model = MB_IOMMU_MODEL_SMMUV3;
    } else if (compat_contains(n->compat_raw, n->compat_len, "riscv,iommu") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-iommu")) {
        kind = MB_BLK_IOMMU;
        sub_model = MB_IOMMU_MODEL_RISCV;
    } else if (compat_contains(n->compat_raw, n->compat_len, "arm,scmi") ||
               compat_contains(n->compat_raw, n->compat_len, "arm,scmi-shmem")) {
        kind = MB_BLK_PEER;
        sub_model = MB_PEER_SCMI;
    } else if (compat_contains(n->compat_raw, n->compat_len, "qcom,rpmh-rsc") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,cmd-db") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,smem") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,tcsr-mutex")) {
        kind = MB_BLK_PEER;
        sub_model = MB_PEER_QCOM_RPMH;
    } else if (compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-pmu")) {
        kind = MB_BLK_PEER;
        sub_model = MB_PEER_JH7110_PMU;
    } else if (compat_contains(n->compat_raw, n->compat_len, "sifive,fu740-c000-ccache") ||
               compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-ccache")) {
        kind = MB_BLK_CACHE;
        sub_model = 1U;
    } else if (compat_contains(n->compat_raw, n->compat_len, "qcom,sc8280xp-tsens") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,tsens-v2") ||
               compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-temp")) {
        kind = MB_BLK_SENSOR;
        sub_model = compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-temp") ? 2U : 1U;
    } else if (compat_contains(n->compat_raw, n->compat_len, "snps,dw-apb-i2c") ||
               compat_contains(n->compat_raw, n->compat_len, "cix,sky1-i2c") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-i2c") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-i2c") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,geni-i2c")) {
        kind = MB_BLK_I2C;
    } else if (compat_contains(n->compat_raw, n->compat_len, "snps,dw-apb-gpio") ||
               compat_contains(n->compat_raw, n->compat_len, "arm,pl061") ||
               compat_contains(n->compat_raw, n->compat_len, "cix,sky1-gpio") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-gpio") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-gpio") ||
               compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-sys-pinctrl") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,sc8280xp-tlmm")) {
        kind = MB_BLK_GPIO;
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-sdhci") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-sdhci")) {
        kind = MB_BLK_SDHCI;
        sub_model = 1U; /* SpacemiT SDHCI quirks (preset/timeout) */
    } else if (compat_contains(n->compat_raw, n->compat_len, "generic-sdhci") ||
               compat_contains(n->compat_raw, n->compat_len, "arasan,sdhci") ||
               compat_contains(n->compat_raw, n->compat_len, "cix,sky1-sdhci") ||
               compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-mmc") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,sdhci-msm-v5")) {
        kind = MB_BLK_SDHCI;
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-emac")) {
        kind = MB_BLK_NIC;
        sub_model = MB_NIC_SPACEMIT_EMAC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-dwmac") ||
               compat_contains(n->compat_raw, n->compat_len, "snps,dwmac-5.40a")) {
        kind = MB_BLK_NIC;
        sub_model = MB_NIC_SNPS_DWMAC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-dwmac")) {
        kind = MB_BLK_NIC;
        sub_model = MB_NIC_JH7110_DWMAC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-syscon-apmu")) {
        kind = MB_BLK_CLOCK;
        sub_model = 1U; /* SpacemiT K1 APMU clock/reset controller */
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-syscon-apmu")) {
        kind = MB_BLK_CLOCK;
        sub_model = 2U; /* SpacemiT K3 APMU clock/reset controller */
    } else if (compat_contains(n->compat_raw, n->compat_len, "starfive,jh7110-syscrg")) {
        kind = MB_BLK_CLOCK;
        sub_model = 3U; /* StarFive JH7110 SYSCRG */
    } else if (compat_contains(n->compat_raw, n->compat_len, "qcom,sc8280xp-cpufreq-epss") ||
               compat_contains(n->compat_raw, n->compat_len, "qcom,cpufreq-epss")) {
        kind = MB_BLK_POWER;
        sub_model = 1U; /* Qualcomm SC8280XP EPSS DVFS */
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-syscon-apbc") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-syscon-apbc") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-syscon-mpmu") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-syscon-mpmu")) {
        kind = MB_BLK_RESET;
    } else if (compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-dwc3") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-dwc3")) {
        kind = MB_BLK_USB;
        sub_model = 1U;
    } else if (compat_contains(n->compat_raw, n->compat_len, "arm,psci-1.0") ||
               compat_contains(n->compat_raw, n->compat_len, "arm,psci-0.2") ||
               compat_contains(n->compat_raw, n->compat_len, "arm,psci")) {
        kind = MB_BLK_PEER;
        sub_model = (n->method_raw != nullptr &&
                     compat_contains(n->method_raw, n->method_len, "smc"))
                        ? MB_PEER_PSCI_SMC
                        : MB_PEER_PSCI_HVC;
    } else if (compat_contains(n->compat_raw, n->compat_len, "arm,mali-valhall-csf") ||
               compat_contains(n->compat_raw, n->compat_len, "arm,mali-tyr")) {
        kind = MB_BLK_GPU;
    } else if (compat_contains(n->compat_raw, n->compat_len, "pci-host-ecam-generic") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k1-pcie") ||
               compat_contains(n->compat_raw, n->compat_len, "spacemit,k3-pcie")) {
        kind = MB_BLK_PCI_HOST;
    } else if (n->is_intc) {
        kind = MB_BLK_INTC;
    } else {
        return;
    }

    uint16_t bid = mb_graph_add_block(g, kind, sub_model, n->name, n->compat_first);
    if (bid == MB_BLOCK_NONE) {
        return;
    }
    mb_block_t *blk = &g->blocks[bid];
    blk->phandle = n->phandle;
    blk->freq_hz = n->freq_hz;
    if (n->disabled) {
        blk->state = MB_START_DISABLED;
    }
    bool parent_nc = (parent >= 0) ? scopes[parent].dma_noncoherent : false;
    if (n->dma_noncoherent_set) {
        blk->dma_noncoherent = true;
    } else if (n->dma_coherent_set) {
        blk->dma_noncoherent = false;
    } else {
        blk->dma_noncoherent = parent_nc;
    }
    if (parent >= 0) {
        blk->dma_max_addr = scopes[parent].dma_max_addr;
        blk->dma_offset = scopes[parent].dma_offset;
    }
    if (kind == MB_BLK_NIC && sub_model == MB_NIC_SPACEMIT_EMAC && blk->dma_max_addr == 0ULL) {
        blk->dma_max_addr = 0xffffffffULL; /* SpacemiT K1 EMAC is 32-bit DMA */
    }
    blk->has_reset_iso = n->has_resets;

    /* Decode reg tuples */
    if (n->reg_raw != nullptr && ac <= 2U && sc <= 2U && (ac + sc) > 0U) {
        size_t stride = (size_t)(ac + sc) * 4U;
        for (size_t off = 0; off + stride <= n->reg_len; off += stride) {
            uint64_t base = 0ULL;
            uint64_t sz = 0ULL;
            if (fdt_read_cells(n->reg_raw + off, n->reg_len - off, ac, &base) &&
                fdt_read_cells(n->reg_raw + off + (size_t)ac * 4U,
                               n->reg_len - off - (size_t)ac * 4U, sc, &sz)) {
                uint64_t phys = translate_addr(scopes, parent, base);
                (void)mb_graph_add_range(g, bid,
                                         (mb_reg_range_t){
                                             .base = phys,
                                             .size = sz,
                                             .reg_shift = (uint8_t)eff_reg_shift,
                                             .is_io_port = false,
                                         });
            }
        }
    }

    /* Decode interrupts (ARM GIC 3-cell tuples or 1-cell PLIC IRQ numbers) */
    if (n->irqs_raw != nullptr && n->irqs_len >= 4U) {
        if (kind == MB_BLK_TIMER && sub_model == MB_TIMER_ARM_GENERIC && n->irqs_len >= 12U) {
            for (size_t off = 0; off + 12U <= n->irqs_len && blk->irq_count < 4U; off += 12U) {
                uint32_t typ = read_be32(n->irqs_raw + off);
                uint32_t num = read_be32(n->irqs_raw + off + 4U);
                uint32_t gic_id = (typ == 1U) ? (16U + num) : (32U + num);
                blk->irq_nums[blk->irq_count++] = gic_id;
            }
        } else if (n->irqs_len == 12U && read_be32(n->irqs_raw) <= 1U) {
            uint32_t typ = read_be32(n->irqs_raw);
            uint32_t num = read_be32(n->irqs_raw + 4U);
            blk->irq_nums[blk->irq_count++] = (typ == 1U) ? (16U + num) : (32U + num);
        } else {
            blk->irq_nums[blk->irq_count++] = read_be32(n->irqs_raw);
        }
    }

    if (iparent != 0U && kind != MB_BLK_PEER) {
        (void)mb_graph_add_edge(g, (mb_edge_t){
                                       .kind = MB_EDGE_INTERRUPT,
                                       .from_block = bid,
                                       .to_block = MB_BLOCK_NONE,
                                       .target_phandle = iparent,
                                       .irq = { .number = blk->irq_count > 0U ? blk->irq_nums[0]
                                                                              : 0U,
                                                .trigger = MB_IRQ_LEVEL_HIGH,
                                                .valid = blk->irq_count > 0U },
                                       .resolved = false,
                                   });
    }

    if (kind == MB_BLK_UART && !n->disabled && name_matches_stdout(n->name, stdout_path)) {
        g->console_block = bid;
    }
}

mb_errno_t mb_graph_from_fdt(mb_span_t dtb, uint64_t boot_hw_cpu, mb_graph_t *MB_NONNULL out) {
    fdt_hdr_t h;
    mb_errno_t err = fdt_parse_header(dtb, &h);
    if (mb_is_err(err)) {
        return err;
    }

    mb_graph_init(out);
    out->from_acpi = false;
    out->boot_hw_cpu_id = boot_hw_cpu;

    /* Pass 1: locate /chosen/stdout-path (and resolve alias if needed) + root compatible. */
    char stdout_raw[64] = {};
    char stdout_resolved[64] = {};
    char alias_key[32] = {};

    {
        size_t pos = h.off_struct;
        size_t end = (size_t)h.off_struct + h.size_struct;
        int depth = 0;
        bool in_chosen = false;
        while (pos + 4U <= end) {
            uint32_t tok = read_be32(h.data + pos);
            pos += 4U;
            if (tok == FDT_NOP) {
                continue;
            }
            if (tok == FDT_END) {
                break;
            }
            if (tok == FDT_BEGIN_NODE) {
                const char *name = nullptr;
                if (!fdt_next_name(&h, &pos, &name) || depth >= (int)FDT_MAX_DEPTH) {
                    return MB_EINVAL;
                }
                if (depth == 1 && strcmp(name, "chosen") == 0) {
                    in_chosen = true;
                }
                depth++;
            } else if (tok == FDT_END_NODE) {
                if (depth <= 0) {
                    return MB_EINVAL;
                }
                depth--;
                if (depth == 1) {
                    in_chosen = false;
                }
            } else if (tok == FDT_PROP) {
                if (pos + 8U > end) {
                    return MB_EINVAL;
                }
                uint32_t len = read_be32(h.data + pos);
                uint32_t nameoff = read_be32(h.data + pos + 4U);
                pos += 8U;
                size_t aligned = ((size_t)len + 3U) & ~3U;
                if (aligned > end - pos) {
                    return MB_EINVAL;
                }
                const uint8_t *val = h.data + pos;
                pos += aligned;
                const char *pname = fdt_string(&h, nameoff);
                if (pname == nullptr) {
                    return MB_EINVAL;
                }
                if (depth == 1 && strcmp(pname, "compatible") == 0 && len > 0U) {
                    size_t slen = strnlen((const char *)val, len);
                    copy_cstr(out->machine_id, sizeof(out->machine_id), (const char *)val, slen);
                } else if (in_chosen && depth == 2 && strcmp(pname, "stdout-path") == 0 &&
                           len > 0U) {
                    size_t slen = strnlen((const char *)val, len);
                    copy_cstr(stdout_raw, sizeof(stdout_raw), (const char *)val, slen);
                }
            } else {
                return MB_EINVAL;
            }
        }
    }

    if (stdout_raw[0] != '\0' && stdout_raw[0] != '/') {
        size_t alen = 0U;
        while (stdout_raw[alen] != '\0' && stdout_raw[alen] != ':' && alen + 1U < sizeof(alias_key)) {
            alias_key[alen] = stdout_raw[alen];
            alen++;
        }
        alias_key[alen] = '\0';
    } else {
        copy_cstr(stdout_resolved, sizeof(stdout_resolved), stdout_raw, strlen(stdout_raw));
    }

    /* Pass 2: walk tree, translate ranges, resolve aliases, build blocks/CPUs/edges. */
    fdt_scope_t scopes[PARSE_MAX_DEPTH] = {};
    fdt_node_props_t cur = {};
    bool cur_active = false;
    uint64_t cpu_timebase_hz = 0ULL;
    bool saw_riscv_cpu = false;

    size_t pos = h.off_struct;
    size_t end = (size_t)h.off_struct + h.size_struct;
    int depth = 0;

    while (pos + 4U <= end) {
        uint32_t tok = read_be32(h.data + pos);
        pos += 4U;
        if (tok == FDT_NOP) {
            continue;
        }
        if (tok == FDT_END) {
            break;
        }
        if (tok == FDT_BEGIN_NODE) {
            /* Commit parent node properties before descending into its children. */
            if (cur_active && depth > 0) {
                commit_fdt_node(out, scopes, depth - 1, &cur, boot_hw_cpu, &cpu_timebase_hz,
                                &saw_riscv_cpu, stdout_resolved);
                cur_active = false;
            }
            const char *name = nullptr;
            if (!fdt_next_name(&h, &pos, &name) || depth >= PARSE_MAX_DEPTH) {
                return MB_EINVAL;
            }
            fdt_scope_t *sc = &scopes[depth];
            memset(sc, 0, sizeof(*sc));
            sc->addr_cells = 2U;
            sc->size_cells = 2U;
            sc->irq_parent = (depth > 0) ? scopes[depth - 1].irq_parent : 0U;
            sc->dma_noncoherent = (depth > 0) ? scopes[depth - 1].dma_noncoherent : false;
            sc->dma_max_addr = (depth > 0) ? scopes[depth - 1].dma_max_addr : 0ULL;
            sc->dma_offset = (depth > 0) ? scopes[depth - 1].dma_offset : 0ULL;
            sc->is_cpus = (depth == 1 && strcmp(name, "cpus") == 0);
            sc->is_chosen = (depth == 1 && strcmp(name, "chosen") == 0);
            sc->is_aliases = (depth == 1 && strcmp(name, "aliases") == 0);

            memset(&cur, 0, sizeof(cur));
            copy_cstr(cur.name, sizeof(cur.name), name, strlen(name));
            cur_active = (depth > 0);
            depth++;
        } else if (tok == FDT_END_NODE) {
            if (depth <= 0) {
                return MB_EINVAL;
            }
            if (cur_active) {
                commit_fdt_node(out, scopes, depth - 1, &cur, boot_hw_cpu, &cpu_timebase_hz,
                                &saw_riscv_cpu, stdout_resolved);
                cur_active = false;
            }
            depth--;
        } else if (tok == FDT_PROP) {
            if (pos + 8U > end || depth <= 0) {
                return MB_EINVAL;
            }
            uint32_t len = read_be32(h.data + pos);
            uint32_t nameoff = read_be32(h.data + pos + 4U);
            pos += 8U;
            size_t aligned = ((size_t)len + 3U) & ~3U;
            if (aligned > end - pos) {
                return MB_EINVAL;
            }
            const uint8_t *val = h.data + pos;
            pos += aligned;
            const char *pname = fdt_string(&h, nameoff);
            if (pname == nullptr) {
                return MB_EINVAL;
            }
            int d = depth - 1;
            if (scopes[d].is_aliases && alias_key[0] != '\0' && strcmp(pname, alias_key) == 0 &&
                len > 0U) {
                size_t slen = strnlen((const char *)val, len);
                copy_cstr(stdout_resolved, sizeof(stdout_resolved), (const char *)val, slen);
                continue;
            }
            if (strcmp(pname, "#address-cells") == 0 && len == 4U) {
                uint32_t v = read_be32(val);
                scopes[d].addr_cells = (v > 255U) ? 255U : (uint8_t)v;
            } else if (strcmp(pname, "#size-cells") == 0 && len == 4U) {
                uint32_t v = read_be32(val);
                scopes[d].size_cells = (v > 255U) ? 255U : (uint8_t)v;
            } else if (strcmp(pname, "interrupt-parent") == 0 && len == 4U) {
                uint32_t ph = read_be32(val);
                scopes[d].irq_parent = ph;
                cur.irq_parent = ph;
            } else if (strcmp(pname, "ranges") == 0 && len > 0U && d > 0) {
                uint32_t cac = scopes[d].addr_cells;
                uint32_t pac = scopes[d - 1].addr_cells;
                uint32_t csc = scopes[d].size_cells;
                if (cac <= 2U && pac <= 2U && csc <= 2U && (cac + pac + csc) > 0U) {
                    size_t stride = (size_t)(cac + pac + csc) * 4U;
                    for (size_t off = 0; off + stride <= len && scopes[d].range_count < 2U;
                         off += stride) {
                        uint64_t cb = 0ULL, pb = 0ULL, sz = 0ULL;
                        if (fdt_read_cells(val + off, len - off, cac, &cb) &&
                            fdt_read_cells(val + off + (size_t)cac * 4U,
                                           len - off - (size_t)cac * 4U, pac, &pb) &&
                            fdt_read_cells(val + off + (size_t)(cac + pac) * 4U,
                                           len - off - (size_t)(cac + pac) * 4U, csc, &sz)) {
                            scopes[d].ranges[scopes[d].range_count++] = (fdt_range_map_t){
                                .child_base = cb,
                                .parent_base = pb,
                                .size = sz,
                            };
                        }
                    }
                }
            } else if (strcmp(pname, "dma-noncoherent") == 0) {
                scopes[d].dma_noncoherent = true;
                out->bus_dma_noncoherent = true;
                if (cur_active) {
                    cur.dma_noncoherent_set = true;
                }
            } else if (strcmp(pname, "dma-coherent") == 0) {
                scopes[d].dma_noncoherent = false;
                if (cur_active) {
                    cur.dma_coherent_set = true;
                }
            } else if (strcmp(pname, "dma-ranges") == 0 && len > 0U && d > 0) {
                uint32_t cac = scopes[d].addr_cells;
                uint32_t pac = scopes[d - 1].addr_cells;
                uint32_t csc = scopes[d].size_cells;
                if (cac <= 2U && pac <= 2U && csc <= 2U && (cac + pac + csc) > 0U) {
                    size_t stride = (size_t)(cac + pac + csc) * 4U;
                    if (stride <= len) {
                        uint64_t cb = 0ULL, pb = 0ULL, sz = 0ULL;
                        if (fdt_read_cells(val, len, cac, &cb) &&
                            fdt_read_cells(val + (size_t)cac * 4U, len - (size_t)cac * 4U, pac,
                                           &pb) &&
                            fdt_read_cells(val + (size_t)(cac + pac) * 4U,
                                           len - (size_t)(cac + pac) * 4U, csc, &sz) &&
                            sz > 0ULL) {
                            uint64_t end_addr = 0ULL;
                            if (!ckd_add(&end_addr, cb, sz - 1ULL)) {
                                scopes[d].dma_max_addr = end_addr;
                                scopes[d].dma_offset = (cb >= pb) ? (cb - pb) : 0ULL;
                            }
                        }
                    }
                }
            } else if (scopes[d].is_cpus && strcmp(pname, "timebase-frequency") == 0) {
                if (len == 4U) {
                    cpu_timebase_hz = read_be32(val);
                } else if (len == 8U) {
                    cpu_timebase_hz = read_be64(val);
                }
            } else if (cur_active) {
                if (strcmp(pname, "compatible") == 0 && len > 0U) {
                    cur.compat_raw = val;
                    cur.compat_len = len;
                    size_t slen = strnlen((const char *)val, len);
                    copy_cstr(cur.compat_first, sizeof(cur.compat_first), (const char *)val, slen);
                } else if (strcmp(pname, "reg") == 0) {
                    cur.reg_raw = val;
                    cur.reg_len = len;
                } else if (strcmp(pname, "interrupts") == 0) {
                    cur.irqs_raw = val;
                    cur.irqs_len = len;
                } else if (strcmp(pname, "method") == 0) {
                    cur.method_raw = val;
                    cur.method_len = len;
                } else if (strcmp(pname, "device_type") == 0) {
                    cur.devtype_raw = val;
                    cur.devtype_len = len;
                } else if (strcmp(pname, "riscv,isa") == 0 && len > 0U) {
                    cur.isa_raw = val;
                    cur.isa_len = len;
                } else if (strcmp(pname, "riscv,isa-extensions") == 0 && len > 0U) {
                    cur.isa_ext_raw = val;
                    cur.isa_ext_len = len;
                } else if (strcmp(pname, "riscv,cbom-block-size") == 0 && len == 4U) {
                    cur.cbo_block_size = read_be32(val);
                } else if (strcmp(pname, "capacity-dmips-mhz") == 0 && len == 4U) {
                    uint32_t cap = read_be32(val);
                    cur.capacity = (cap > 1024U) ? 1024U : (uint16_t)cap;
                } else if (strcmp(pname, "resets") == 0 && len > 0U) {
                    cur.has_resets = true;
                } else if (strcmp(pname, "riscv,delegation") == 0 ||
                           strcmp(pname, "riscv,children") == 0) {
                    cur.is_m_mode_aplic = true;
                } else if ((strcmp(pname, "phandle") == 0 ||
                            strcmp(pname, "linux,phandle") == 0) &&
                           len == 4U) {
                    cur.phandle = read_be32(val);
                } else if (strcmp(pname, "status") == 0 && len > 0U) {
                    if (!compat_contains(val, len, "okay") && !compat_contains(val, len, "ok")) {
                        cur.disabled = true;
                    }
                } else if (strcmp(pname, "interrupt-controller") == 0) {
                    cur.is_intc = true;
                } else if (strcmp(pname, "reg-shift") == 0 && len == 4U) {
                    cur.reg_shift = read_be32(val);
                } else if (strcmp(pname, "timebase-frequency") == 0 ||
                           strcmp(pname, "clock-frequency") == 0) {
                    if (len == 4U) {
                        cur.freq_hz = read_be32(val);
                    } else if (len == 8U) {
                        cur.freq_hz = read_be64(val);
                    }
                }
            }
        } else {
            return MB_EINVAL;
        }
    }

    /* Synthesize SBI peer & SBI timer on RISC-V DTBs (docs/lld/machine-graph.md). */
    if (saw_riscv_cpu) {
        if (mb_graph_find_first(out, MB_BLK_PEER, MB_PEER_SBI) == nullptr) {
            (void)mb_graph_add_block(out, MB_BLK_PEER, MB_PEER_SBI, "sbi", "riscv,sbi");
        }
        if (mb_graph_find_first(out, MB_BLK_TIMER, MB_TIMER_RISCV_SBI) == nullptr) {
            uint16_t tid = mb_graph_add_block(out, MB_BLK_TIMER, MB_TIMER_RISCV_SBI, "sbi-timer",
                                              "riscv,timer");
            if (tid != MB_BLOCK_NONE) {
                out->blocks[tid].freq_hz = (cpu_timebase_hz != 0ULL) ? cpu_timebase_hz : 10000000ULL;
            }
        }
    }

    mb_graph_apply_corrections(out);
    mb_graph_resolve(out);
    return MB_OK;
}
