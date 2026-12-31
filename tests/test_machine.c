/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Host unit tests for Layer 2 machine graph (ACPI, FDT, EFI systab,
 * reserved-memory, corrections, cycle/dangling/overlap detection, fuzz edge cases).
 */

#include <lib/dma_safety.h>
#include <machine/graph.h>
#include <mb/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    fwrite(buf, 1U, len, stdout);
}

static void check(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

/* ---- Minimal FDT builder for deterministic unit tests ---- */

typedef struct {
    uint8_t sbuf[4096];
    size_t slen;
    char strs[1024];
    size_t str_len;
    uint64_t rsv_addr[4];
    uint64_t rsv_size[4];
    size_t rsv_cnt;
} fdt_builder_t;

static void fb_be32(fdt_builder_t *b, uint32_t v) {
    b->sbuf[b->slen++] = (uint8_t)(v >> 24);
    b->sbuf[b->slen++] = (uint8_t)(v >> 16);
    b->sbuf[b->slen++] = (uint8_t)(v >> 8);
    b->sbuf[b->slen++] = (uint8_t)(v & 0xffU);
}

static uint32_t fb_str(fdt_builder_t *b, const char *s) {
    uint32_t off = (uint32_t)b->str_len;
    size_t n = strlen(s) + 1U;
    memcpy(b->strs + b->str_len, s, n);
    b->str_len += n;
    return off;
}

static void fb_begin(fdt_builder_t *b, const char *name) {
    fb_be32(b, 1U);
    size_t n = strlen(name) + 1U;
    memcpy(b->sbuf + b->slen, name, n);
    b->slen += n;
    while ((b->slen & 3U) != 0U) {
        b->sbuf[b->slen++] = 0U;
    }
}

static void fb_end(fdt_builder_t *b) {
    fb_be32(b, 2U);
}

static void fb_prop(fdt_builder_t *b, const char *name, const void *val, uint32_t len) {
    uint32_t noff = fb_str(b, name);
    fb_be32(b, 3U);
    fb_be32(b, len);
    fb_be32(b, noff);
    if (len > 0U) {
        memcpy(b->sbuf + b->slen, val, len);
        b->slen += len;
    }
    while ((b->slen & 3U) != 0U) {
        b->sbuf[b->slen++] = 0U;
    }
}

static void fb_prop_u32(fdt_builder_t *b, const char *name, uint32_t v) {
    uint8_t tmp[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    fb_prop(b, name, tmp, 4U);
}

static void fb_prop_str(fdt_builder_t *b, const char *name, const char *s) {
    fb_prop(b, name, s, (uint32_t)(strlen(s) + 1U));
}

static size_t fb_finish(fdt_builder_t *b, uint8_t *out, size_t cap) {
    fb_be32(b, 9U); /* FDT_END */
    uint32_t off_rsv = 40U;
    uint32_t rsv_bytes = (uint32_t)((b->rsv_cnt + 1U) * 16U);
    uint32_t off_struct = off_rsv + rsv_bytes;
    uint32_t off_strings = off_struct + (uint32_t)b->slen;
    uint32_t total = off_strings + (uint32_t)b->str_len;
    check(total <= cap, "FDT builder buffer overflow");
    memset(out, 0, total);

    uint32_t hdr[10] = { 0xd00dfeedU, total, off_struct, off_strings, off_rsv,
                         17U,         16U,   0U,         (uint32_t)b->str_len, (uint32_t)b->slen };
    for (size_t i = 0; i < 10U; i++) {
        out[i * 4U + 0] = (uint8_t)(hdr[i] >> 24);
        out[i * 4U + 1] = (uint8_t)(hdr[i] >> 16);
        out[i * 4U + 2] = (uint8_t)(hdr[i] >> 8);
        out[i * 4U + 3] = (uint8_t)(hdr[i] & 0xffU);
    }
    for (size_t i = 0; i < b->rsv_cnt; i++) {
        uint64_t vals[2] = { b->rsv_addr[i], b->rsv_size[i] };
        for (size_t k = 0; k < 2U; k++) {
            uint8_t *p = out + off_rsv + i * 16U + k * 8U;
            for (int j = 7; j >= 0; j--) {
                p[7 - j] = (uint8_t)(vals[k] >> (j * 8));
            }
        }
    }
    memcpy(out + off_struct, b->sbuf, b->slen);
    memcpy(out + off_strings, b->strs, b->str_len);
    return total;
}

typedef struct {
    uint64_t bases[8];
    uint64_t sizes[8];
    bool no_maps[8];
    size_t count;
} rsv_log_t;

static void on_rsv(uint64_t base, uint64_t size, bool no_map, void *ctx) {
    rsv_log_t *log = (rsv_log_t *)ctx;
    if (log->count < 8U) {
        log->bases[log->count] = base;
        log->sizes[log->count] = size;
        log->no_maps[log->count] = no_map;
        log->count++;
    }
}

static void test_fdt_riscv_and_reserved(void) {
    fdt_builder_t fb = {};
    fb.rsv_addr[0] = 0x80000000ULL;
    fb.rsv_size[0] = 0x40000ULL;
    fb.rsv_cnt = 1U;

    fb_begin(&fb, "");
    fb_prop_str(&fb, "compatible", "riscv-virtio");
    fb_prop_u32(&fb, "#address-cells", 2U);
    fb_prop_u32(&fb, "#size-cells", 2U);

    /* /reserved-memory */
    fb_begin(&fb, "reserved-memory");
    fb_prop_u32(&fb, "#address-cells", 2U);
    fb_prop_u32(&fb, "#size-cells", 2U);
    fb_begin(&fb, "fw@80040000");
    fb_prop(&fb, "no-map", nullptr, 0U);
    uint8_t rsv_reg[16] = { 0, 0, 0, 0, 0x80, 0x04, 0, 0, 0, 0, 0, 0, 0, 0x02, 0, 0 };
    fb_prop(&fb, "reg", rsv_reg, 16U);
    fb_end(&fb);
    fb_end(&fb);

    /* /aliases & /chosen */
    fb_begin(&fb, "aliases");
    fb_prop_str(&fb, "serial0", "/soc/serial@10000000");
    fb_end(&fb);
    fb_begin(&fb, "chosen");
    fb_prop_str(&fb, "stdout-path", "serial0:115200n8");
    fb_end(&fb);

    /* /cpus (4 harts) */
    fb_begin(&fb, "cpus");
    fb_prop_u32(&fb, "#address-cells", 1U);
    fb_prop_u32(&fb, "#size-cells", 0U);
    fb_prop_u32(&fb, "timebase-frequency", 10000000U);
    for (uint32_t i = 0; i < 4U; i++) {
        char cname[16];
        snprintf(cname, sizeof(cname), "cpu@%u", i);
        fb_begin(&fb, cname);
        fb_prop_str(&fb, "device_type", "cpu");
        fb_prop_str(&fb, "compatible", "riscv");
        fb_prop_u32(&fb, "reg", i);
        fb_end(&fb);
    }
    fb_end(&fb);

    /* /soc with ranges translation (+0x10000000) */
    fb_begin(&fb, "soc");
    fb_prop_u32(&fb, "#address-cells", 1U);
    fb_prop_u32(&fb, "#size-cells", 1U);
    uint8_t soc_ranges[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0, 0 };
    fb_prop(&fb, "ranges", soc_ranges, 16U);

    fb_begin(&fb, "plic@c000000");
    fb_prop_str(&fb, "compatible", "riscv,plic0");
    fb_prop(&fb, "interrupt-controller", nullptr, 0U);
    fb_prop_u32(&fb, "phandle", 10U);
    uint8_t plic_reg[8] = { 0x0c, 0, 0, 0, 0x00, 0x40, 0, 0 };
    fb_prop(&fb, "reg", plic_reg, 8U);
    fb_end(&fb);

    fb_begin(&fb, "serial@10000000");
    fb_prop_str(&fb, "compatible", "ns16550a");
    fb_prop_u32(&fb, "interrupt-parent", 10U);
    fb_prop_u32(&fb, "interrupts", 10U);
    uint8_t uart_reg[8] = { 0, 0, 0, 0, 0, 0, 1, 0 };
    fb_prop(&fb, "reg", uart_reg, 8U);
    fb_end(&fb);

    fb_end(&fb); /* /soc */
    fb_end(&fb); /* / */

    uint8_t blob[8192];
    size_t len = fb_finish(&fb, blob, sizeof(blob));
    mb_span_t span = { .ptr = blob, .len = len };

    rsv_log_t rlog = {};
    check(!mb_is_err(mb_fdt_reserved_memory(span, on_rsv, &rlog)), "reserved_memory failed");
    check(rlog.count == 2U, "expected 2 reserved ranges");
    check(rlog.bases[0] == 0x80000000ULL && rlog.sizes[0] == 0x40000ULL && rlog.no_maps[0],
          "memrsv[0] mismatch");
    check(rlog.bases[1] == 0x80040000ULL && rlog.sizes[1] == 0x20000ULL && rlog.no_maps[1],
          "/reserved-memory mismatch");

    mb_graph_t *g = calloc(1U, sizeof(*g));
    check(g != nullptr, "alloc graph");
    check(!mb_is_err(mb_graph_from_fdt(span, 0ULL, g)), "mb_graph_from_fdt failed");
    check(g->cpu_count == 4U, "expected 4 riscv CPUs");
    check(g->dangling_count == 0U && g->cycle_count == 0U && g->overlap_count == 0U,
          "unexpected graph errors");
    check(g->console_block != MB_BLOCK_NONE, "console_block not selected");
    const mb_block_t *uart = &g->blocks[g->console_block];
    check(uart->kind == MB_BLK_UART && uart->sub_model == MB_UART_16550_MMIO, "uart model");
    const mb_reg_range_t *ur = mb_graph_block_range(g, uart, 0U);
    check(ur != nullptr && ur->base == 0x10000000ULL, "ranges translation failed for UART");
    const mb_block_t *tmr = mb_graph_find_first(g, MB_BLK_TIMER, MB_TIMER_RISCV_SBI);
    check(tmr != nullptr && tmr->freq_hz == 10000000ULL, "synthesized SBI timer missing");
    check(mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_SBI) != nullptr, "SBI peer missing");
    /* PLIC must appear before UART in start_order[] due to interrupt-parent edge. */
    const mb_block_t *plic = mb_graph_find_first(g, MB_BLK_INTC, MB_INTC_PLIC);
    check(plic != nullptr, "PLIC missing");
    int plic_pos = -1, uart_pos = -1;
    for (uint16_t i = 0; i < g->start_count; i++) {
        if (g->start_order[i] == plic->id) {
            plic_pos = (int)i;
        }
        if (g->start_order[i] == uart->id) {
            uart_pos = (int)i;
        }
    }
    check(plic_pos >= 0 && uart_pos > plic_pos, "start_order must place PLIC before UART");
    free(g);
}

/* ---- Synthetic ACPI + EFI test ---- */

typedef struct {
    uint8_t mem[16384];
    size_t len;
} mem_reader_ctx_t;

static bool mem_read(void *ctx, mb_paddr_t pa, size_t len, mb_span_t *out) {
    mem_reader_ctx_t *m = (mem_reader_ctx_t *)ctx;
    if (pa.raw >= m->len || len > m->len - pa.raw) {
        return false;
    }
    out->ptr = m->mem + pa.raw;
    out->len = len;
    return true;
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)v);
    put_le32(p + 4, (uint32_t)(v >> 32));
}

static void fix_checksum(uint8_t *p, size_t len, size_t cksum_off) {
    p[cksum_off] = 0U;
    uint8_t sum = 0U;
    for (size_t i = 0; i < len; i++) {
        sum = (uint8_t)(sum + p[i]);
    }
    p[cksum_off] = (uint8_t)(0U - sum);
}

static void test_acpi_q35_and_efi(void) {
    mem_reader_ctx_t *m = calloc(1U, sizeof(*m));
    check(m != nullptr, "alloc mem");
    m->len = sizeof(m->mem);
    mb_fw_reader_t rd = { .ctx = m, .read_bytes = mem_read };

    /* EFI System Table @ 0x100, ConfigTable @ 0x200, RSDP @ 0x300, XSDT @ 0x400 */
    memcpy(m->mem + 0x100, "IBI SYST", 8U);
    put_le64(m->mem + 0x100 + 104, 1ULL);
    put_le64(m->mem + 0x100 + 112, 0x200ULL);
    static const uint8_t acpi20_guid[16] = { 0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11,
                                             0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81 };
    memcpy(m->mem + 0x200, acpi20_guid, 16U);
    put_le64(m->mem + 0x200 + 16, 0x300ULL);

    mb_paddr_t rsdp = {}, dtb = {};
    check(!mb_is_err(mb_efi_find_tables(&rd, (mb_paddr_t){ 0x100ULL }, &rsdp, &dtb)),
          "efi_find_tables failed");
    check(rsdp.raw == 0x300ULL && dtb.raw == 0ULL, "RSDP addr mismatch");

    /* RSDP v2 @ 0x300 */
    uint8_t *rp = m->mem + 0x300;
    memcpy(rp, "RSD PTR ", 8U);
    rp[15] = 2U;
    put_le32(rp + 20, 36U);
    put_le64(rp + 24, 0x400ULL);
    fix_checksum(rp, 20U, 8U);
    fix_checksum(rp, 36U, 32U);

    /* MADT @ 0x500: 4 LAPIC CPUs + 1 IOAPIC + 1 ISO */
    uint8_t *madt = m->mem + 0x500;
    memcpy(madt, "APIC", 4U);
    put_le32(madt + 36, 0xfee00000U);
    put_le32(madt + 40, 1U); /* PCAT_COMPAT */
    size_t pos = 44U;
    for (uint8_t c = 0; c < 4U; c++) {
        madt[pos + 0] = 0U;
        madt[pos + 1] = 8U;
        madt[pos + 2] = c;
        madt[pos + 3] = c;
        put_le32(madt + pos + 4, 1U);
        pos += 8U;
    }
    madt[pos + 0] = 1U;
    madt[pos + 1] = 12U;
    put_le32(madt + pos + 4, 0xfec00000U);
    put_le32(madt + pos + 8, 0U);
    pos += 12U;
    madt[pos + 0] = 2U;
    madt[pos + 1] = 10U;
    madt[pos + 3] = 0U;
    put_le32(madt + pos + 4, 2U);
    put_le16(madt + pos + 8, 0U);
    pos += 10U;
    put_le32(madt + 4, (uint32_t)pos);
    fix_checksum(madt, pos, 9U);

    /* HPET @ 0x600 */
    uint8_t *hpet = m->mem + 0x600;
    memcpy(hpet, "HPET", 4U);
    put_le32(hpet + 4, 56U);
    hpet[40] = 0U;
    put_le64(hpet + 44, 0xfed00000ULL);
    fix_checksum(hpet, 56U, 9U);

    /* SPCR @ 0x700 (COM1 0x3f8) */
    uint8_t *spcr = m->mem + 0x700;
    memcpy(spcr, "SPCR", 4U);
    put_le32(spcr + 4, 80U);
    spcr[36] = 0U; /* 16550 */
    spcr[40] = 1U; /* System I/O */
    put_le64(spcr + 44, 0x3f8ULL);
    put_le32(spcr + 54, 4U);
    fix_checksum(spcr, 80U, 9U);

    /* XSDT @ 0x400 */
    uint8_t *xsdt = m->mem + 0x400;
    memcpy(xsdt, "XSDT", 4U);
    memcpy(xsdt + 10, "BOCHS ", 6U);
    put_le32(xsdt + 4, 36U + 3U * 8U);
    put_le64(xsdt + 36, 0x500ULL);
    put_le64(xsdt + 44, 0x600ULL);
    put_le64(xsdt + 52, 0x700ULL);
    fix_checksum(xsdt, 36U + 3U * 8U, 9U);

    mb_graph_t *g = calloc(1U, sizeof(*g));
    check(g != nullptr, "alloc graph");
    check(!mb_is_err(mb_graph_from_acpi(&rd, rsdp, 0ULL, nullptr, g)), "acpi parse failed");
    check(strcmp(g->machine_id, "BOCHS") == 0, "ACPI OEM ID mismatch");
    check(g->cpu_count == 4U && g->has_legacy_8259 && g->iso_count == 1U, "MADT parse mismatch");
    check(mb_graph_find_first(g, MB_BLK_INTC, MB_INTC_LAPIC) != nullptr, "LAPIC missing");
    check(mb_graph_find_first(g, MB_BLK_INTC, MB_INTC_IOAPIC) != nullptr, "IOAPIC missing");
    check(mb_graph_find_first(g, MB_BLK_TIMER, MB_TIMER_HPET) != nullptr, "HPET missing");
    check(g->console_block != MB_BLOCK_NONE &&
              g->blocks[g->console_block].sub_model == MB_UART_16550_IO,
          "SPCR UART missing");

    free(g);
    free(m);
}

static void test_cycles_dangling_overlaps_and_corrections(void) {
    mb_graph_t *g = calloc(1U, sizeof(*g));
    check(g != nullptr, "alloc graph");
    mb_graph_init(g);
    memcpy(g->machine_id, "modernbsd,quirk-test", 21U);

    uint16_t a = mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_HPET, "a", nullptr);
    uint16_t b = mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_HPET, "b", nullptr);
    uint16_t c = mb_graph_add_block(g, MB_BLK_UART, MB_UART_16550_MMIO, "u", nullptr);
    uint16_t d = mb_graph_add_block(g, MB_BLK_INTC, MB_INTC_PLIC, "intc", nullptr);
    g->blocks[d].phandle = 77U;

    /* Cycle a <-> b */
    check(mb_graph_add_edge(
        g, (mb_edge_t){ .kind = MB_EDGE_BUS, .from_block = a, .to_block = b, .resolved = true }),
          "add edge a->b");
    check(mb_graph_add_edge(
        g, (mb_edge_t){ .kind = MB_EDGE_BUS, .from_block = b, .to_block = a, .resolved = true }),
          "add edge b->a");

    /* Self-edge on INTC must be ignored, NOT treated as a cycle */
    check(mb_graph_add_edge(g, (mb_edge_t){ .kind = MB_EDGE_INTERRUPT,
                                            .from_block = d,
                                            .target_phandle = 77U,
                                            .resolved = false }),
          "add self edge");

    /* Dangling phandle on a separate block */
    uint16_t bad = mb_graph_add_block(g, MB_BLK_PCI_HOST, 0U, "bad-pci", nullptr);
    check(mb_graph_add_edge(g, (mb_edge_t){ .kind = MB_EDGE_INTERRUPT,
                                            .from_block = bad,
                                            .target_phandle = 9999U,
                                            .resolved = false }),
          "add dangling edge");

    /* Overlapping MMIO ranges between c and d */
    check(mb_graph_add_range(g, c, (mb_reg_range_t){ .base = 0x10000000ULL, .size = 0x2000ULL }),
          "range c");
    check(mb_graph_add_range(g, d, (mb_reg_range_t){ .base = 0x10001000ULL, .size = 0x2000ULL }),
          "range d");

    mb_graph_apply_corrections(g);
    mb_graph_resolve(g);

    check(g->cycle_count == 2U, "expected 2 cyclic blocks");
    check(g->blocks[a].state == MB_START_WRONG && g->blocks[b].state == MB_START_WRONG,
          "cyclic blocks must be WRONG");
    check(g->dangling_count == 1U && g->blocks[bad].state == MB_START_WRONG,
          "dangling block must be WRONG");
    check(g->blocks[d].state == MB_START_OK, "INTC self-edge must remain OK");
    check(g->overlap_count == 1U, "expected 1 MMIO overlap");
    check(g->ranges[g->blocks[c].first_range].reg_shift == 2U, "board correction did not run");

    /* Malformed / truncated FDT inputs must return EINVAL cleanly under ASan */
    uint8_t bad_dtb[32] = { 0xd0, 0x0d, 0xfe, 0xed };
    check(mb_graph_from_fdt((mb_span_t){ bad_dtb, sizeof(bad_dtb) }, 0ULL, g).code ==
              MB_EINVAL.code,
          "truncated FDT must fail");
    check(mb_graph_from_fdt((mb_span_t){ nullptr, 0U }, 0ULL, g).code == MB_EINVAL.code,
          "null FDT must fail");

    free(g);
}

static void test_fdt_spacemit_k1_and_k3(void) {
    /* 1. Orange Pi RV2 (SpacemiT K1): 8x X60, PLIC, dma-noncoherent, no IOMMU, EMAC + SDHCI + APMU */
    {
        fdt_builder_t fb = {};
        fb_begin(&fb, "");
        static const char k1_compat[] = "xunlong,orangepi-rv2\0spacemit,k1";
        fb_prop(&fb, "compatible", k1_compat, sizeof(k1_compat));
        fb_prop_u32(&fb, "#address-cells", 2U);
        fb_prop_u32(&fb, "#size-cells", 2U);

        fb_begin(&fb, "aliases");
        fb_prop_str(&fb, "serial0", "/soc/serial@d4017000");
        fb_end(&fb);
        fb_begin(&fb, "chosen");
        fb_prop_str(&fb, "stdout-path", "serial0");
        fb_end(&fb);

        fb_begin(&fb, "cpus");
        fb_prop_u32(&fb, "#address-cells", 1U);
        fb_prop_u32(&fb, "#size-cells", 0U);
        fb_prop_u32(&fb, "timebase-frequency", 24000000U);
        for (uint32_t i = 0U; i < 8U; i++) {
            char cname[16];
            snprintf(cname, sizeof(cname), "cpu@%u", i);
            fb_begin(&fb, cname);
            fb_prop_str(&fb, "device_type", "cpu");
            static const char x60_compat[] = "spacemit,x60\0riscv";
            fb_prop(&fb, "compatible", x60_compat, sizeof(x60_compat));
            fb_prop_u32(&fb, "reg", i);
            fb_prop_str(&fb, "riscv,isa",
                        "rv64imafdcbv_zicbom_zicond_sstc_svpbmt_svinval_svnapot");
            fb_prop_u32(&fb, "riscv,cbom-block-size", 64U);
            fb_end(&fb);
        }
        fb_end(&fb);

        fb_begin(&fb, "soc");
        fb_prop_u32(&fb, "#address-cells", 2U);
        fb_prop_u32(&fb, "#size-cells", 2U);
        fb_prop(&fb, "dma-noncoherent", nullptr, 0U);

        fb_begin(&fb, "plic@e0000000");
        static const char plic_c[] = "spacemit,k1-plic\0sifive,plic-1.0.0";
        fb_prop(&fb, "compatible", plic_c, sizeof(plic_c));
        fb_prop(&fb, "interrupt-controller", nullptr, 0U);
        fb_prop_u32(&fb, "phandle", 20U);
        uint8_t plic_reg[16] = { 0, 0, 0, 0, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0 };
        fb_prop(&fb, "reg", plic_reg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "system-controller@d4282800");
        fb_prop_str(&fb, "compatible", "spacemit,k1-syscon-apmu");
        uint8_t apmu_reg[16] = { 0, 0, 0, 0, 0xd4, 0x28, 0x28, 0, 0, 0, 0, 0, 0, 0, 0x10, 0 };
        fb_prop(&fb, "reg", apmu_reg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "serial@d4017000");
        static const char uart_c[] = "spacemit,k1-uart\0intel,xscale-uart";
        fb_prop(&fb, "compatible", uart_c, sizeof(uart_c));
        fb_prop_u32(&fb, "interrupt-parent", 20U);
        fb_prop_u32(&fb, "interrupts", 42U);
        uint8_t ureg[16] = { 0, 0, 0, 0, 0xd4, 0x01, 0x70, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
        fb_prop(&fb, "reg", ureg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "ethernet@cac80000");
        fb_prop_str(&fb, "compatible", "spacemit,k1-emac");
        fb_prop_u32(&fb, "interrupt-parent", 20U);
        fb_prop_u32(&fb, "interrupts", 131U);
        fb_prop_u32(&fb, "resets", 1U);
        uint8_t ereg[16] = { 0, 0, 0, 0, 0xca, 0xc8, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0 };
        fb_prop(&fb, "reg", ereg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "sdhci@d4280000");
        fb_prop_str(&fb, "compatible", "spacemit,k1-sdhci");
        fb_prop_u32(&fb, "interrupt-parent", 20U);
        fb_prop_u32(&fb, "interrupts", 99U);
        fb_prop_u32(&fb, "resets", 2U);
        uint8_t sreg[16] = { 0, 0, 0, 0, 0xd4, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0 };
        fb_prop(&fb, "reg", sreg, 16U);
        fb_end(&fb);

        fb_end(&fb); /* /soc */
        fb_end(&fb); /* / */

        uint8_t blob[8192];
        size_t len = fb_finish(&fb, blob, sizeof(blob));
        mb_graph_t *g = calloc(1U, sizeof(*g));
        check(g != nullptr, "alloc k1 graph");
        check(!mb_is_err(mb_graph_from_fdt((mb_span_t){ blob, len }, 0ULL, g)), "k1 fdt parse");
        check(g->cpu_count == 8U, "k1 8 harts");
        check(g->bus_dma_noncoherent && g->cbo_block_size == 64U, "k1 dma-noncoherent & cbo=64");
        check((g->cpus[0].isa_features & (MB_ISA_RV_V | MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC |
                                          MB_ISA_RV_AI_MATRIX)) ==
                  (MB_ISA_RV_V | MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC | MB_ISA_RV_AI_MATRIX),
              "k1 hart 0 ISA features");
        check((g->cpus[4].isa_features & MB_ISA_RV_AI_MATRIX) == 0ULL,
              "k1 hart 4 lacks AI matrix");
        check(mb_graph_find_first(g, MB_BLK_IOMMU, 0U) == nullptr, "k1 must have no IOMMU");
        const mb_block_t *emac = mb_graph_find_first(g, MB_BLK_NIC, MB_NIC_SPACEMIT_EMAC);
        check(emac != nullptr && emac->dma_noncoherent && emac->dma_max_addr == 0xffffffffULL &&
                  emac->has_reset_iso,
              "k1 emac 32-bit non-coherent DMA + reset iso");
        const mb_block_t *sdh = mb_graph_find_first(g, MB_BLK_SDHCI, 1U);
        check(sdh != nullptr && sdh->dma_noncoherent && sdh->dma_max_addr == 0xffffffffULL,
              "k1 sdhci quirks + 32-bit DMA");
        check(g->console_block != MB_BLOCK_NONE &&
                  g->blocks[g->console_block].sub_model == MB_UART_XSCALE_MMIO &&
                  g->ranges[g->blocks[g->console_block].first_range].reg_shift == 2U,
              "k1 xscale uart reg_shift=2");
        free(g);
    }

    /* 2. Banana Pi BPI-SM10 (SpacemiT K3): 8x asymmetric X100, AIA APLIC+IMSIC, RV-IOMMU, DWMAC */
    {
        fdt_builder_t fb = {};
        fb_begin(&fb, "");
        static const char k3_compat[] = "bananapi,bpi-sm10\0spacemit,k3";
        fb_prop(&fb, "compatible", k3_compat, sizeof(k3_compat));
        fb_prop_u32(&fb, "#address-cells", 2U);
        fb_prop_u32(&fb, "#size-cells", 2U);

        fb_begin(&fb, "cpus");
        fb_prop_u32(&fb, "#address-cells", 1U);
        fb_prop_u32(&fb, "#size-cells", 0U);
        fb_prop_u32(&fb, "timebase-frequency", 24000000U);
        for (uint32_t i = 0U; i < 8U; i++) {
            char cname[16];
            snprintf(cname, sizeof(cname), "cpu@%u", i);
            fb_begin(&fb, cname);
            fb_prop_str(&fb, "device_type", "cpu");
            static const char x100_c[] = "spacemit,x100\0riscv";
            fb_prop(&fb, "compatible", x100_c, sizeof(x100_c));
            fb_prop_u32(&fb, "reg", i);
            if (i < 4U) {
                static const char ext_ai[] = "i\0m\0a\0f\0d\0c\0b\0v\0h\0zicbom\0sstc\0xsmt";
                fb_prop(&fb, "riscv,isa-extensions", ext_ai, sizeof(ext_ai));
                fb_prop_u32(&fb, "capacity-dmips-mhz", 1024U);
            } else {
                static const char ext_gen[] = "i\0m\0a\0f\0d\0c\0b\0v\0h\0zicbom\0sstc";
                fb_prop(&fb, "riscv,isa-extensions", ext_gen, sizeof(ext_gen));
                fb_prop_u32(&fb, "capacity-dmips-mhz", 768U);
            }
            fb_prop_u32(&fb, "riscv,cbom-block-size", 64U);
            fb_end(&fb);
        }
        fb_end(&fb);

        fb_begin(&fb, "soc");
        fb_prop_u32(&fb, "#address-cells", 2U);
        fb_prop_u32(&fb, "#size-cells", 2U);
        fb_prop(&fb, "dma-noncoherent", nullptr, 0U);

        fb_begin(&fb, "interrupt-controller@e0400000");
        static const char imsic_c[] = "spacemit,k3-imsics\0riscv,imsics";
        fb_prop(&fb, "compatible", imsic_c, sizeof(imsic_c));
        fb_prop(&fb, "interrupt-controller", nullptr, 0U);
        fb_prop_u32(&fb, "phandle", 30U);
        uint8_t ireg[16] = { 0, 0, 0, 0, 0xe0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0 };
        fb_prop(&fb, "reg", ireg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "interrupt-controller@e0804000");
        static const char aplic_c[] = "spacemit,k3-aplic\0riscv,aplic";
        fb_prop(&fb, "compatible", aplic_c, sizeof(aplic_c));
        fb_prop(&fb, "interrupt-controller", nullptr, 0U);
        fb_prop_u32(&fb, "phandle", 31U);
        uint8_t areg[16] = { 0, 0, 0, 0, 0xe0, 0x80, 0x40, 0, 0, 0, 0, 0, 0, 0, 0x80, 0 };
        fb_prop(&fb, "reg", areg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "iommu@e0900000");
        static const char iommu_c[] = "spacemit,k3-iommu\0riscv,iommu";
        fb_prop(&fb, "compatible", iommu_c, sizeof(iommu_c));
        uint8_t mreg[16] = { 0, 0, 0, 0, 0xe0, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0 };
        fb_prop(&fb, "reg", mreg, 16U);
        fb_end(&fb);

        fb_begin(&fb, "ethernet@cac80000");
        static const char dw_c[] = "spacemit,k3-dwmac\0snps,dwmac-5.40a";
        fb_prop(&fb, "compatible", dw_c, sizeof(dw_c));
        fb_prop_u32(&fb, "interrupt-parent", 31U);
        fb_prop_u32(&fb, "interrupts", 131U);
        fb_prop_u32(&fb, "resets", 1U);
        uint8_t dreg[16] = { 0, 0, 0, 0, 0xca, 0xc8, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0 };
        fb_prop(&fb, "reg", dreg, 16U);
        fb_end(&fb);

        fb_end(&fb); /* /soc */
        fb_end(&fb); /* / */

        uint8_t blob[8192];
        size_t len = fb_finish(&fb, blob, sizeof(blob));
        mb_graph_t *g = calloc(1U, sizeof(*g));
        check(g != nullptr, "alloc k3 graph");
        check(!mb_is_err(mb_graph_from_fdt((mb_span_t){ blob, len }, 0ULL, g)), "k3 fdt parse");
        check(g->cpu_count == 8U, "k3 8 harts");
        check(g->cpus[0].capacity == 1024U && g->cpus[4].capacity == 768U, "k3 asymmetric cap");
        check((g->cpus[0].isa_features & (MB_ISA_RV_H | MB_ISA_RV_AI_MATRIX)) ==
                  (MB_ISA_RV_H | MB_ISA_RV_AI_MATRIX),
              "k3 hart 0 H+AI");
        check((g->cpus[4].isa_features & MB_ISA_RV_AI_MATRIX) == 0ULL &&
                  (g->cpus[4].isa_features & MB_ISA_RV_H) != 0ULL,
              "k3 hart 4 H without AI");
        check(mb_graph_find_first(g, MB_BLK_INTC, MB_INTC_APLIC) != nullptr, "k3 APLIC present");
        check(mb_graph_find_first(g, MB_BLK_INTC, MB_INTC_IMSIC) != nullptr, "k3 IMSIC present");
        check(mb_graph_find_first(g, MB_BLK_IOMMU, MB_IOMMU_MODEL_RISCV) != nullptr,
              "k3 riscv,iommu present");
        const mb_block_t *dw = mb_graph_find_first(g, MB_BLK_NIC, MB_NIC_SNPS_DWMAC);
        check(dw != nullptr && dw->dma_noncoherent && dw->dma_max_addr == 0xffffffffffULL,
              "k3 dwmac 40-bit non-coherent DMA");
        free(g);
    }
}

static void test_m10_remaining_boards_graphs(void) {
    /* 1. VisionFive 2 (JH7110): skips S7 hart 0, keeps 4x U74 harts 1..4, injects CCache+PMU. */
    {
        fdt_builder_t fb = {};
        fb_begin(&fb, "");
        static const char vf2_c[] = "starfive,visionfive-2-v1.3b\0starfive,jh7110";
        fb_prop(&fb, "compatible", vf2_c, sizeof(vf2_c));
        fb_prop_u32(&fb, "#address-cells", 2U);
        fb_prop_u32(&fb, "#size-cells", 2U);

        fb_begin(&fb, "cpus");
        fb_prop_u32(&fb, "#address-cells", 1U);
        fb_prop_u32(&fb, "#size-cells", 0U);
        fb_prop_u32(&fb, "timebase-frequency", 4000000U);

        /* Hart 0: SiFive S7 monitor core (MUST be skipped even if status isn't disabled!) */
        fb_begin(&fb, "cpu@0");
        fb_prop_str(&fb, "device_type", "cpu");
        static const char s7_c[] = "sifive,s7\0riscv";
        fb_prop(&fb, "compatible", s7_c, sizeof(s7_c));
        fb_prop_u32(&fb, "reg", 0U);
        fb_end(&fb);

        for (uint32_t h = 1U; h <= 4U; h++) {
            char cname[16];
            snprintf(cname, sizeof(cname), "cpu@%u", h);
            fb_begin(&fb, cname);
            fb_prop_str(&fb, "device_type", "cpu");
            static const char u74_c[] = "sifive,u74-mc\0riscv";
            fb_prop(&fb, "compatible", u74_c, sizeof(u74_c));
            fb_prop_u32(&fb, "reg", h);
            fb_prop_str(&fb, "riscv,isa", "rv64imafdc_zba_zbb");
            fb_end(&fb);
        }
        fb_end(&fb);
        fb_end(&fb);

        uint8_t blob[4096];
        size_t len = fb_finish(&fb, blob, sizeof(blob));
        mb_graph_t *g = calloc(1U, sizeof(*g));
        check(g != nullptr, "alloc vf2 graph");
        check(!mb_is_err(mb_graph_from_fdt((mb_span_t){ blob, len }, 1ULL, g)), "vf2 fdt parse");
        check(g->cpu_count == 4U && g->cpus[0].hw_id == 1ULL && g->cpus[3].hw_id == 4ULL,
              "vf2 skips S7 hart 0 and maps 4x U74 harts 1..4");
        check((g->cpus[0].isa_features & (MB_ISA_RV_ZICBOM | MB_ISA_RV_SVPBMT)) == 0ULL,
              "vf2 U74 has neither Zicbom nor Svpbmt");
        check(mb_graph_find_first(g, MB_BLK_CACHE, 1U) != nullptr, "vf2 SiFive CCache injected");
        check(mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_JH7110_PMU) != nullptr,
              "vf2 JH7110 PMU injected");
        free(g);
    }

    /* 2. Radxa Dragon Q8B (SC8280XP), Mac Pro 6,1, Z690 Hybrid, OptiPlex 3060 corrections. */
    {
        mb_graph_t *g = calloc(1U, sizeof(*g));
        check(g != nullptr, "alloc m10 graph");

        /* Dragon Q8B */
        mb_graph_init(g);
        memcpy(g->machine_id, "QCOM-SC8280XP", 14U);
        for (uint32_t i = 0U; i < 8U; i++) {
            (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){ .hw_id = i * 0x100ULL, .can_start = true });
        }
        mb_graph_apply_corrections(g);
        mb_graph_resolve(g);
        check(g->cpus[0].capacity == 680U && g->cpus[4].capacity == 1024U,
              "Dragon Q8B 4x Silver + 4x Gold");
        check(mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_QCOM_RPMH) != nullptr &&
                  mb_graph_find_first(g, MB_BLK_POWER, 1U) != nullptr &&
                  mb_graph_find_first(g, MB_BLK_SENSOR, 1U) != nullptr,
              "Dragon Q8B RPMh + EPSS + TSENS injected");

        /* Mac Pro 6,1 */
        mb_graph_init(g);
        memcpy(g->machine_id, "MacPro6,1", 10U);
        for (uint32_t i = 0U; i < 4U; i++) {
            (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){ .hw_id = i, .can_start = true });
        }
        mb_graph_apply_corrections(g);
        mb_graph_resolve(g);
        check(mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_APPLE_SMC) != nullptr,
              "MacPro6,1 Apple SMC peer injected");

        /* Z690 build server (Core i7-12700KF: 8P/16HT + 4E = 20 threads) */
        mb_graph_init(g);
        memcpy(g->machine_id, "Z690-BUILD", 11U);
        for (uint32_t i = 0U; i < 20U; i++) {
            (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){ .hw_id = i, .can_start = true });
        }
        mb_graph_apply_corrections(g);
        mb_graph_resolve(g);
        check(g->cpus[0].capacity == 1024U && g->cpus[15].capacity == 1024U &&
                  g->cpus[16].capacity == 560U && g->cpus[19].capacity == 560U,
              "Z690 hybrid 16 P-threads + 4 E-cores");

        /* M11 ASRock B650E Taichi Lite + Ryzen 7 9700X (8C/16T single CCD + ITE Super I/O) */
        mb_graph_init(g);
        memcpy(g->machine_id, "ASRock-B650E-Taichi", 20U);
        for (uint32_t i = 0U; i < 16U; i++) {
            (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){ .hw_id = i, .can_start = true });
        }
        mb_graph_apply_corrections(g);
        mb_graph_resolve(g);
        check(g->cpus[0].capacity == 1024U && g->cpus[15].capacity == 1024U &&
                  g->cpus[15].cluster_id == 0U,
              "B650E Ryzen 7 9700X single-CCD uniform capacity");
        check(mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_ITE_SUPERIO) != nullptr,
              "B650E ITE Super I/O peer injected");
        free(g);
    }
}

int main(void) {
    test_fdt_riscv_and_reserved();
    test_fdt_spacemit_k1_and_k3();
    test_m10_remaining_boards_graphs();
    test_acpi_q35_and_efi();
    test_cycles_dangling_overlaps_and_corrections();
    printf("test_machine: FDT (incl. SpacemiT K1/K3, VisionFive 2), ACPI (incl. Dragon Q8B, MacPro6,1, Z690), EFI, reserved-memory, cycles, overlaps, corrections OK\n");
    return 0;
}
