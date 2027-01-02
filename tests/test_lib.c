/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Host ASan/UBSan unit tests for pure C23 Layer 2 libraries:
 * lib/maps (AVL range map), lib/archive (POSIX ustar/PAX tar),
 * lib/elf (ELF64 + #! shebang), and lib/signals (FreeBSD signal state machine).
 */

#include <lib/accel.h>
#include <lib/input.h>
#include <lib/kld.h>
#include <lib/panthor.h>
#include <lib/radeon.h>
#include <lib/i915.h>
#include <lib/adreno.h>
#include <lib/nova.h>
#include <lib/jail.h>
#include <lib/pf.h>
#include <lib/dma_safety.h>
#include <lib/qcom.h>
#include <lib/m10_boards.h>
#include <lib/m11_dev.h>
#include <lib/security.h>
#include <lib/sound.h>
#include <lib/aml.h>
#include <lib/archive.h>
#include <lib/elf.h>
#include <lib/epoch.h>
#include <lib/geom.h>
#include <lib/lease.h>
#include <lib/maps.h>
#include <lib/msdos.h>
#include <lib/netparse.h>
#include <lib/power.h>
#include <lib/sched.h>
#include <lib/signals.h>
#include <lib/tcp.h>
#include <lib/ufs.h>
#include <lib/nvlist.h>
#include <lib/zfs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t mb_platform_irq_save(void) {
    return 0ULL;
}
void mb_platform_irq_restore(uint64_t saved) {
    (void)saved;
}
void mb_platform_cpu_relax(void) {
}
void mb_platform_lock_check_acquire(uint8_t rank) {
    (void)rank;
}
void mb_platform_lock_check_release(uint8_t rank) {
    (void)rank;
}
void mb_platform_post_irq_enable(void) {
}
[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg) {
    fprintf(stderr, "PANIC: %s\n", msg);
    abort();
}

static void check(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

/* ---- 1. lib/maps AVL range map tests ---- */

static mb_map_node_t *hm_alloc(void *ctx) {
    (void)ctx;
    return calloc(1U, sizeof(mb_map_node_t));
}

static void hm_free(void *ctx, mb_map_node_t *node) {
    (void)ctx;
    free(node);
}

static void test_maps(void) {
    mb_map_ops_t ops = { .alloc_node = hm_alloc, .free_node = hm_free };
    mb_map_t m;
    mb_map_init(&m, &ops);

    /* Insert 3 ranges, verify overlap rejected */
    mb_map_entry_t e1 = { .start = 0x10000ULL, .end = 0x20000ULL, .prot = MB_VM_PROT_READ | MB_VM_PROT_WRITE, .max_prot = 7U };
    mb_map_entry_t e2 = { .start = 0x40000ULL, .end = 0x50000ULL, .prot = MB_VM_PROT_READ | MB_VM_PROT_EXEC, .max_prot = 7U };
    mb_map_entry_t e3 = { .start = 0x20000ULL, .end = 0x30000ULL, .prot = MB_VM_PROT_READ, .max_prot = 7U };
    check(!mb_is_err(mb_map_insert(&m, &e1)), "insert e1");
    check(!mb_is_err(mb_map_insert(&m, &e2)), "insert e2");
    check(!mb_is_err(mb_map_insert(&m, &e3)), "insert e3");
    mb_map_entry_t bad = { .start = 0x18000ULL, .end = 0x24000ULL, .prot = 1U, .max_prot = 7U };
    check(mb_map_insert(&m, &bad).code == MB_EEXIST.code, "overlap must fail with EEXIST");

    /* Find gap between 0x30000 and 0x40000 */
    uint64_t gap = 0ULL;
    check(mb_map_find_space(&m, 0x10000ULL, 0x100000ULL, 0x10000ULL, 4096ULL, 0ULL, &gap),
          "find_space gap");
    check(gap == 0x30000ULL, "expected gap at 0x30000");

    /* Hole punch split in middle of [0x10000, 0x20000) */
    check(!mb_is_err(mb_map_remove_range(&m, 0x14000ULL, 0x18000ULL, nullptr, nullptr)),
          "split remove");
    check(mb_map_find(&m, 0x12000ULL) != nullptr, "left piece intact");
    check(mb_map_find(&m, 0x15000ULL) == nullptr, "middle hole removed");
    check(mb_map_find(&m, 0x19000ULL) != nullptr, "right piece intact");
    check(m.count == 4U, "count after split");

    /* Partial mprotect split */
    check(!mb_is_err(mb_map_protect_range(&m, 0x44000ULL, 0x48000ULL, MB_VM_PROT_READ)),
          "protect split");
    mb_map_entry_t *mid = mb_map_find(&m, 0x45000ULL);
    mb_map_entry_t *lft = mb_map_find(&m, 0x41000ULL);
    check(mid != nullptr && mid->prot == MB_VM_PROT_READ, "middle prot updated");
    check(lft != nullptr && lft->prot == (MB_VM_PROT_READ | MB_VM_PROT_EXEC), "left prot unchanged");

    mb_map_clear(&m);
    check(m.count == 0U, "map cleared");
}

/* ---- 2. lib/archive POSIX ustar tar tests ---- */

static void tar_put_octal(uint8_t *dst, size_t len, uint64_t val) {
    snprintf((char *)dst, len, "%0*llo", (int)(len - 1U), (unsigned long long)val);
}

static void tar_finish_hdr(uint8_t *hdr) {
    memcpy(hdr + 257U, "ustar", 6U);
    memcpy(hdr + 263U, "00", 2U);
    memset(hdr + 148U, ' ', 8U);
    uint64_t sum = 0ULL;
    for (size_t i = 0U; i < 512U; i++) {
        sum += hdr[i];
    }
    tar_put_octal(hdr + 148U, 8U, sum);
}

typedef struct {
    size_t files;
    size_t dirs;
    size_t hardlinks;
    size_t symlinks;
    bool saw_hello;
} tar_counts_t;

static mb_errno_t on_tar_ent(const mb_tar_entry_t *e, void *ctx) {
    tar_counts_t *c = (tar_counts_t *)ctx;
    if (e->kind == MB_TAR_DIR) {
        c->dirs++;
    } else if (e->kind == MB_TAR_FILE) {
        c->files++;
        if (strcmp(e->path, "etc/shells") == 0 && e->size == 10U &&
            memcmp(e->data.ptr, "/rescue/sh", 10U) == 0) {
            c->saw_hello = true;
        }
    } else if (e->kind == MB_TAR_HARDLINK) {
        c->hardlinks++;
        check(strcmp(e->linkname, "rescue/sh") == 0, "hardlink target");
    } else if (e->kind == MB_TAR_SYMLINK) {
        c->symlinks++;
    }
    return MB_OK;
}

static void test_archive(void) {
    uint8_t buf[512U * 7U];
    memset(buf, 0, sizeof(buf));

    /* Entry 0: dir ./etc/ */
    uint8_t *h0 = buf + 0U;
    memcpy(h0, "./etc/", 6U);
    tar_put_octal(h0 + 100U, 8U, 0755U);
    tar_put_octal(h0 + 124U, 12U, 0U);
    h0[156] = '5';
    tar_finish_hdr(h0);

    /* Entry 1: file ./etc/shells (10 bytes) */
    uint8_t *h1 = buf + 512U;
    memcpy(h1, "./etc/shells", 12U);
    tar_put_octal(h1 + 100U, 8U, 0644U);
    tar_put_octal(h1 + 124U, 12U, 10U);
    h1[156] = '0';
    tar_finish_hdr(h1);
    memcpy(buf + 1024U, "/rescue/sh", 10U);

    /* Entry 2: hardlink rescue/ls -> ./rescue/sh */
    uint8_t *h2 = buf + 1536U;
    memcpy(h2, "rescue/ls", 9U);
    tar_put_octal(h2 + 100U, 8U, 0755U);
    tar_put_octal(h2 + 124U, 12U, 0U);
    h2[156] = '1';
    memcpy(h2 + 157U, "./rescue/sh", 11U);
    tar_finish_hdr(h2);

    /* Entry 3: symlink bin/sh -> /rescue/sh */
    uint8_t *h3 = buf + 2048U;
    memcpy(h3, "bin/sh", 6U);
    tar_put_octal(h3 + 100U, 8U, 0777U);
    tar_put_octal(h3 + 124U, 12U, 0U);
    h3[156] = '2';
    memcpy(h3 + 157U, "/rescue/sh", 10U);
    tar_finish_hdr(h3);

    tar_counts_t cnt = {};
    check(!mb_is_err(mb_tar_walk((mb_span_t){ buf, sizeof(buf) }, on_tar_ent, &cnt)),
          "tar walk failed");
    check(cnt.dirs == 1U && cnt.files == 1U && cnt.hardlinks == 1U && cnt.symlinks == 1U &&
              cnt.saw_hello,
          "tar counts mismatch");

    /* Bad checksum must fail */
    buf[10] ^= 0xffU;
    check(mb_tar_walk((mb_span_t){ buf, sizeof(buf) }, on_tar_ent, &cnt).code == MB_EINVAL.code,
          "corrupt tar must fail");
}

/* ---- 3. lib/elf & shebang tests ---- */

static void test_elf(void) {
    uint8_t img[256];
    memset(img, 0, sizeof(img));
    img[0] = 0x7fU;
    img[1] = 'E';
    img[2] = 'L';
    img[3] = 'F';
    img[4] = 2U;
    img[5] = 1U;
    img[6] = 1U;
    img[16] = 2U; /* ET_EXEC */
    img[18] = (uint8_t)MB_EM_X86_64;
    /* e_entry = 0x401000 */
    img[24] = 0x00U;
    img[25] = 0x10U;
    img[26] = 0x40U;
    /* e_phoff = 64, e_phentsize = 56, e_phnum = 1 */
    img[32] = 64U;
    img[54] = 56U;
    img[56] = 1U;
    /* PT_LOAD at offset 64: flags=RX (5), offset=0, vaddr=0x400000, filesz=128, memsz=256 */
    uint8_t *ph = img + 64U;
    ph[0] = 1U;
    ph[4] = 5U;
    ph[18] = 0x40U;
    ph[32] = 128U;
    ph[40] = 0U;
    ph[41] = 1U;

    mb_elf_info_t info = {};
    check(!mb_is_err(mb_elf_parse((mb_span_t){ img, sizeof(img) }, MB_EM_X86_64, &info)),
          "elf parse valid");
    check(info.entry == 0x401000ULL && info.seg_count == 1U &&
              info.segs[0].prot == (MB_VM_PROT_READ | MB_VM_PROT_EXEC),
          "elf segment mismatch");
    check(mb_elf_parse((mb_span_t){ img, sizeof(img) }, MB_EM_AARCH64, &info).code ==
              MB_ENOEXEC.code,
          "wrong machine must fail");

    const char *shb = "#! /rescue/sh -e \necho hi\n";
    char interp[64] = {}, arg[64] = {};
    bool has_arg = false;
    check(!mb_is_err(mb_elf_parse_shebang((mb_span_t){ (const uint8_t *)shb, strlen(shb) }, interp,
                                          sizeof(interp), arg, sizeof(arg), &has_arg)),
          "shebang parse");
    check(strcmp(interp, "/rescue/sh") == 0 && has_arg && strcmp(arg, "-e") == 0,
          "shebang values");
}

/* ---- 4. lib/signals state machine tests ---- */

static void test_signals(void) {
    mb_sigstate_t st;
    mb_sigstate_init(&st);

    /* Uncatchable SIGKILL */
    mb_sigact_t act = { .handler = 0x401234ULL, .flags = MB_SA_RESTART };
    check(mb_sigstate_set_action(&st, MB_SIGKILL, &act, nullptr).code == MB_EINVAL.code,
          "catching SIGKILL must fail");

    /* Catch SIGINT with SA_RESETHAND */
    act.flags = MB_SA_RESETHAND;
    check(!mb_is_err(mb_sigstate_set_action(&st, MB_SIGINT, &act, nullptr)), "set SIGINT");

    /* Block SIGINT, post it -> pending but not deliverable */
    mb_sigset_t blk;
    mb_sigset_empty(&blk);
    mb_sigset_add(&blk, MB_SIGINT);
    check(!mb_is_err(mb_sigstate_procmask(&st, MB_SIG_BLOCK, &blk, nullptr)), "block SIGINT");
    check(!mb_sigstate_post(&st, MB_SIGINT), "blocked SIGINT not immediately deliverable");
    check(!mb_sigstate_has_deliverable(&st), "no deliverable while blocked");

    /* Unblock -> deliverable, SA_RESETHAND resets handler to SIG_DFL */
    check(!mb_is_err(mb_sigstate_procmask(&st, MB_SIG_UNBLOCK, &blk, nullptr)), "unblock SIGINT");
    mb_sig_delivery_t del = {};
    check(mb_sigstate_dequeue(&st, &del) && del.signo == MB_SIGINT &&
              del.disp == MB_SIGDISP_CATCH && del.handler == 0x401234ULL,
          "dequeue caught SIGINT");
    check(st.actions[MB_SIGINT - 1].handler == MB_SIG_DFL, "SA_RESETHAND must reset to DFL");
}

/* ---- 5. lib/lease gate & ledger tests ---- */

static uint32_t tl_cpu_id(void *ctx) {
    (void)ctx;
    return 0U;
}
static uint32_t tl_cpu_count(void *ctx) {
    (void)ctx;
    return 2U;
}
static void tl_noop(void *ctx) {
    (void)ctx;
}

static void test_lease(void) {
    static const mb_lease_world_t w = {
        .cpu_id = tl_cpu_id,
        .cpu_count = tl_cpu_count,
        .wait_step = tl_noop,
        .wake_drain = tl_noop,
    };
    mb_gate_t g;
    mb_gate_init(&g, &w, nullptr);
    check(mb_is_ok(mb_gate_enter(&g)), "gate enter");
    mb_gate_leave(&g);
    check(mb_gate_drain(&g, 16U), "gate drain");
    check(mb_gate_enter(&g).code == MB_ENXIO.code, "closed gate returns ENXIO");

    mb_ledger_t l;
    mb_ledger_init(&l);
    uint32_t id1 = 0U;
    uint32_t id2 = 0U;
    check(mb_is_ok(mb_ledger_add(&l, MB_GRANT_REGS, "bar0", 0x1000ULL, &id1)), "ledger add 1");
    check(mb_is_ok(mb_ledger_add(&l, MB_GRANT_DMA, "vq0", 0x2000ULL, &id2)), "ledger add 2");
    check(mb_ledger_count(&l) == 2U, "ledger count 2");
    mb_grant_entry_t pop = {};
    check(mb_ledger_pop_kind(&l, MB_GRANT_DMA, &pop) && pop.id == id2, "ledger pop DMA");
    check(mb_ledger_remove(&l, id1), "ledger remove 1");
    check(mb_ledger_count(&l) == 0U, "ledger empty");
}

/* ---- 6. lib/epoch SMR tests ---- */

static size_t g_epoch_freed = 0U;
static void test_epoch_free_cb(mb_epoch_node_t *MB_NONNULL node) {
    (void)node;
    g_epoch_freed++;
}

static void test_epoch(void) {
    static const mb_epoch_world_t w = {
        .cpu_id = tl_cpu_id,
        .cpu_count = tl_cpu_count,
        .pin = tl_noop,
        .unpin = tl_noop,
    };
    mb_epoch_t ep;
    mb_epoch_init(&ep, &w, nullptr);
    g_epoch_freed = 0U;

    mb_epoch_node_t n1 = {};
    mb_epoch_enter(&ep);
    mb_epoch_retire(&ep, &n1, test_epoch_free_cb);
    check(mb_epoch_poll(&ep) == 0U && g_epoch_freed == 0U, "cannot free while reader active");
    mb_epoch_exit(&ep);
    check(mb_epoch_poll(&ep) == 1U && g_epoch_freed == 1U, "freed once reader exited");
    check(mb_epoch_pending(&ep) == 0U, "epoch pending 0");
}

/* ---- 7. lib/geom GPT & MBR tests ---- */

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}
static void wr64le(uint8_t *p, uint64_t v) {
    wr32le(p, (uint32_t)(v & 0xffffffffULL));
    wr32le(p + 4U, (uint32_t)(v >> 32));
}

static void test_geom(void) {
    uint8_t disk[34 * 512];
    memset(disk, 0, sizeof(disk));
    /* Protective MBR */
    disk[446 + 4] = 0xeeU;
    wr32le(disk + 446 + 8, 1U);
    wr32le(disk + 446 + 12, 4095U);
    disk[510] = 0x55U;
    disk[511] = 0xaaU;

    /* GPT partition entry 0: FreeBSD UFS labeled "rootfs" */
    uint8_t *e0 = disk + 2 * 512;
    static const uint8_t ufs_guid[16] = {
        0xb6, 0x7c, 0x6e, 0x51, 0xcf, 0x6e, 0xd6, 0x11,
        0x8f, 0xf8, 0x00, 0x02, 0x2d, 0x09, 0x71, 0x2b,
    };
    memcpy(e0, ufs_guid, 16U);
    e0[16] = 1U;
    wr64le(e0 + 32, 64ULL);
    wr64le(e0 + 40, 4000ULL);
    const char *lbl = "rootfs";
    for (size_t i = 0U; lbl[i] != '\0'; i++) {
        e0[56 + i * 2] = (uint8_t)lbl[i];
    }

    uint32_t arr_crc = mb_crc32_ieee(disk + 2 * 512, 128U * 128U);
    uint8_t *hdr = disk + 512;
    memcpy(hdr, "EFI PART", 8U);
    wr32le(hdr + 12, 92U);
    wr64le(hdr + 40, 34ULL);
    wr64le(hdr + 48, 4062ULL);
    wr64le(hdr + 72, 2ULL);
    wr32le(hdr + 80, 128U);
    wr32le(hdr + 84, 128U);
    wr32le(hdr + 88, arr_crc);
    wr32le(hdr + 16, mb_crc32_ieee(hdr, 92U));

    mb_part_table_t tbl = {};
    check(mb_is_ok(mb_part_parse((mb_span_t){ disk, sizeof(disk) }, 512U, 4096ULL, &tbl)),
          "GPT parse");
    check(tbl.scheme == MB_PART_GPT && tbl.count == 1U, "GPT 1 entry");
    check(tbl.entries[0].kind == MB_PKIND_FREEBSD_UFS && tbl.entries[0].start_lba == 64ULL &&
              tbl.entries[0].sector_count == 3937ULL && strcmp(tbl.entries[0].label, "rootfs") == 0,
          "GPT entry values");

    /* Corrupt CRC -> rejected */
    hdr[16] ^= 1U;
    check(mb_is_err(mb_part_parse((mb_span_t){ disk, sizeof(disk) }, 512U, 4096ULL, &tbl)),
          "corrupted GPT CRC rejected");
}

/* ---- 8. lib/ufs UFS2 superblock, CG, dinode, directory, SU+J tests ---- */

static void test_ufs(void) {
    /* Verify standard Castagnoli CRC32C ("123456789" -> ~0xe3069283 == 0x1cf96d7c raw) */
    uint32_t c = mb_crc32c_raw(0xffffffffU, (const uint8_t *)"123456789", 9U) ^ 0xffffffffU;
    check(c == 0xe3069283U, "CRC32C test vector");

    /* Synthetic UFS2 superblock with CK_SUPERBLOCK */
    uint8_t raw_sb[MB_UFS_SBLOCK_SIZE];
    memset(raw_sb, 0, sizeof(raw_sb));
    wr32le(raw_sb + 8, 16U);             /* sblkno */
    wr32le(raw_sb + 12, 24U);            /* cblkno */
    wr32le(raw_sb + 16, 32U);            /* iblkno */
    wr32le(raw_sb + 20, 48U);            /* dblkno */
    wr32le(raw_sb + 44, 1U);             /* ncg */
    wr32le(raw_sb + 48, 32768U);         /* bsize */
    wr32le(raw_sb + 52, 4096U);          /* fsize */
    wr32le(raw_sb + 56, 8U);             /* frag */
    wr32le(raw_sb + 80, 15U);            /* bshift */
    wr32le(raw_sb + 84, 12U);            /* fshift */
    wr32le(raw_sb + 96, 3U);             /* fragshift */
    wr32le(raw_sb + 100, 3U);            /* fsbtodb */
    wr32le(raw_sb + 104, 2048U);         /* sbsize */
    wr32le(raw_sb + 116, 4096U);         /* nindir */
    wr32le(raw_sb + 120, 128U);          /* inopb */
    wr32le(raw_sb + 156, 4096U);         /* cssize */
    wr32le(raw_sb + 160, 4096U);         /* cgsize */
    wr32le(raw_sb + 184, 256U);          /* ipg */
    wr32le(raw_sb + 188, 1024U);         /* fpg */
    wr64le(raw_sb + 1080, 1024ULL);      /* size */
    wr64le(raw_sb + 1088, 976ULL);       /* dsize */
    wr64le(raw_sb + 1096, 48ULL);        /* csaddr */
    wr32le(raw_sb + 1308, MB_UFS_CK_SUPERBLOCK | MB_UFS_CK_CYLGRP | MB_UFS_CK_INODE);
    wr32le(raw_sb + 1312, MB_UFS_FLAG_METACKHASH);
    wr32le(raw_sb + 1320, 120U);         /* maxsymlinklen */
    wr32le(raw_sb + 1372, MB_UFS2_MAGIC);
    wr32le(raw_sb + 1304, mb_ufs_sb_calc_ckhash(raw_sb, 2048U));

    mb_ufs_sb_t sb = {};
    check(mb_is_ok(mb_ufs_sb_parse((mb_span_t){ raw_sb, sizeof(raw_sb) }, &sb)), "UFS2 sb parse");
    check(sb.bsize == 32768 && sb.fsize == 4096 && sb.inopb == 128U, "UFS2 sb fields");

    /* Directory insert/find/remove round-trip */
    uint8_t dir[MB_UFS_DIRBLKSIZ];
    mb_ufs_dir_init_empty(dir, 2U, 2U);
    check(mb_ufs_dir_insert(dir, sizeof(dir), 42U, 8U, "hello.txt", 9U), "UFS dir insert");
    mb_ufs_dirent_t de = {};
    check(mb_is_ok(mb_ufs_dir_find((mb_span_t){ dir, sizeof(dir) }, "hello.txt", 9U, &de)) &&
              de.ino == 42U && de.type == 8U,
          "UFS dir find");
    uint32_t removed_ino = 0U;
    check(mb_ufs_dir_remove(dir, sizeof(dir), "hello.txt", 9U, &removed_ino) && removed_ino == 42U,
          "UFS dir remove");
    check(mb_ufs_dir_find((mb_span_t){ dir, sizeof(dir) }, "hello.txt", 9U, &de).code ==
              MB_ENOENT.code,
          "UFS dir removed gone");

    /* Dinode encode/parse with CK_INODE */
    mb_ufs2_dinode_t ino = { .mode = 0100644U, .nlink = 1U, .size = 1234ULL, .db = { 64 } };
    uint8_t raw_ino[MB_UFS2_DINODE_SIZE];
    mb_ufs2_dinode_encode(&sb, &ino, raw_ino, sizeof(raw_ino));
    mb_ufs2_dinode_t ino2 = {};
    check(mb_is_ok(mb_ufs2_dinode_parse(&sb, (mb_span_t){ raw_ino, sizeof(raw_ino) }, &ino2)),
          "UFS2 dinode parse");
    check(ino2.mode == 0100644U && ino2.size == 1234ULL && ino2.db[0] == 64, "dinode values");

    /* SU+J segment & record parse */
    uint8_t seg[512];
    memset(seg, 0, sizeof(seg));
    wr64le(seg + 0, 10ULL);
    wr64le(seg + 8, 9ULL);
    seg[16] = 1U; /* cnt */
    seg[18] = 1U; /* blocks */
    wr32le(seg + 32, (uint32_t)MB_UFS_JOP_ADDREF);
    wr32le(seg + 36, 42U);
    mb_ufs_jseg_t js = {};
    mb_ufs_jrec_t jr = {};
    check(mb_is_ok(mb_ufs_suj_parse_seg((mb_span_t){ seg, sizeof(seg) }, &js)) && js.seq == 10ULL,
          "SU+J seg parse");
    check(mb_is_ok(mb_ufs_suj_parse_rec((mb_span_t){ seg + 32, 32U }, &jr)) &&
              jr.op == MB_UFS_JOP_ADDREF && jr.ino == 42U,
          "SU+J rec parse");
}

/* ---- 9. lib/msdos FAT32 BPB & directory tests ---- */

static void test_msdos(void) {
    uint8_t boot[512];
    memset(boot, 0, sizeof(boot));
    boot[11] = 0x00U;
    boot[12] = 0x02U; /* 512 bps */
    boot[13] = 1U;    /* 1 sec/clus */
    boot[14] = 32U;   /* rsvd */
    boot[16] = 2U;    /* 2 FATs */
    wr32le(boot + 32, 100000U); /* tot32 -> > 65525 clusters => FAT32 */
    wr32le(boot + 36, 780U);    /* fatsz32 */
    wr32le(boot + 44, 2U);      /* root_clus */
    memcpy(boot + 71, "EFISYS     ", 11U);
    boot[510] = 0x55U;
    boot[511] = 0xaaU;

    mb_msdos_bpb_t bpb = {};
    check(mb_is_ok(mb_msdos_parse_bpb((mb_span_t){ boot, sizeof(boot) }, &bpb)), "FAT32 BPB parse");
    check(bpb.type == MB_FAT_32 && bpb.root_clus == 2U, "FAT32 type");
    uint8_t sname[11];
    check(mb_msdos_format_short_name("loader.efi", sname) && memcmp(sname, "LOADER  EFI", 11U) == 0,
          "8.3 format");
}

/* ---- 10. lib/netparse & BPF VM tests ---- */

static void test_netparse(void) {
    /* Ethernet + VLAN round-trip */
    mb_eth_hdr_t eh = {
        .dst = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .src = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 },
        .ethertype = MB_ETHERTYPE_IPV4,
        .has_vlan = true,
        .vlan_tci = 100U,
    };
    uint8_t buf[128] = {};
    size_t elen = 0U;
    check(mb_is_ok(mb_write_eth(buf, sizeof(buf), &eh, &elen)) && elen == 18U, "write eth+vlan");
    mb_eth_hdr_t eh2 = {};
    mb_span_t pay = {};
    check(mb_is_ok(mb_parse_eth((mb_span_t){ buf, elen + 4U }, &eh2, &pay)) && eh2.has_vlan &&
              eh2.vlan_tci == 100U && eh2.ethertype == MB_ETHERTYPE_IPV4 && pay.len == 4U,
          "parse eth+vlan");

    /* ARP round-trip */
    mb_arp_pkt_t arp = {
        .oper = MB_ARP_OP_REQUEST,
        .sha = { 0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc },
        .spa = 0x0f02000aU, /* 10.0.2.15 */
        .tpa = 0x0202000aU, /* 10.0.2.2 */
    };
    size_t alen = 0U;
    check(mb_is_ok(mb_write_arp(buf, sizeof(buf), &arp, &alen)) && alen == 28U, "write arp");
    mb_arp_pkt_t arp2 = {};
    check(mb_is_ok(mb_parse_arp((mb_span_t){ buf, alen }, &arp2)) && arp2.oper == MB_ARP_OP_REQUEST &&
              arp2.spa == arp.spa && arp2.tpa == arp.tpa,
          "parse arp");

    /* IPv4 + UDP4 round-trip + checksum */
    uint8_t ubuf[64] = {};
    size_t ulen = 0U;
    check(mb_is_ok(mb_write_udp4(ubuf, sizeof(ubuf), 0x0f02000aU, 0x0202000aU, 68U, 67U, "DHCP",
                                 4U, &ulen)) &&
              ulen == 12U,
          "write udp4");
    mb_ipv4_hdr_t ip4 = {
        .total_len = (uint16_t)(20U + ulen),
        .id = 0x1234U,
        .ttl = 64U,
        .proto = MB_IPPROTO_UDP,
        .src = 0x0f02000aU,
        .dst = 0x0202000aU,
    };
    size_t ilen = 0U;
    check(mb_is_ok(mb_write_ipv4(buf, sizeof(buf), &ip4, &ilen)) && ilen == 20U, "write ipv4");
    memcpy(buf + ilen, ubuf, ulen);
    mb_ipv4_hdr_t ip4_out = {};
    mb_span_t ip_pay = {};
    check(mb_is_ok(mb_parse_ipv4((mb_span_t){ buf, ilen + ulen }, true, &ip4_out, &ip_pay)) &&
              ip4_out.proto == MB_IPPROTO_UDP && ip_pay.len == ulen,
          "parse ipv4 verified");
    mb_udp_hdr_t uh = {};
    mb_span_t u_pay = {};
    check(mb_is_ok(mb_parse_udp(ip_pay, &uh, &u_pay)) && uh.src_port == 68U && uh.dst_port == 67U &&
              u_pay.len == 4U && memcmp(u_pay.ptr, "DHCP", 4U) == 0,
          "parse udp4");
    check(mb_inet_pseudo4_cksum(ip4_out.src, ip4_out.dst, MB_IPPROTO_UDP, ip_pay.ptr, ip_pay.len) ==
              0U,
          "udp4 checksum valid");

    /* IPv6 + TCP options round-trip */
    mb_tcp_hdr_t th = {
        .src_port = 50000U,
        .dst_port = 80U,
        .seq = 0x11223344U,
        .ack = 0x55667788U,
        .flags = MB_TCP_SYN | MB_TCP_ACK,
        .window = 4096U,
        .has_mss = true,
        .mss = 1440U,
        .has_wscale = true,
        .wscale = 6U,
        .sack_permitted = true,
        .has_ts = true,
        .ts_val = 1000U,
        .ts_ecr = 900U,
    };
    size_t tlen = 0U;
    check(mb_is_ok(mb_write_tcp_hdr(buf, sizeof(buf), &th, &tlen)) && tlen >= 40U, "write tcp opts");
    mb_tcp_hdr_t th2 = {};
    mb_span_t tpay = {};
    check(mb_is_ok(mb_parse_tcp((mb_span_t){ buf, tlen }, &th2, &tpay)) && th2.has_mss &&
              th2.mss == 1440U && th2.has_wscale && th2.wscale == 6U && th2.sack_permitted &&
              th2.has_ts && th2.ts_val == 1000U && th2.ts_ecr == 900U,
          "parse tcp opts");

    /* Classic BPF filter: accept Ethernet IPv4 (ethertype 0x0800) only */
    mb_bpf_insn_t prog[] = {
        { .code = 0x28U, .jt = 0U, .jf = 0U, .k = 12U },      /* LDH [12] */
        { .code = 0x15U, .jt = 0U, .jf = 1U, .k = 0x0800U },  /* JEQ #0x0800, +0, +1 */
        { .code = 0x06U, .jt = 0U, .jf = 0U, .k = 65535U },   /* RET #65535 */
        { .code = 0x06U, .jt = 0U, .jf = 0U, .k = 0U },       /* RET #0 */
    };
    check(mb_bpf_validate(prog, MB_ARRAY_LEN(prog)), "bpf validate good");
    uint8_t ipv4_frame[20] = {};
    ipv4_frame[12] = 0x08U;
    ipv4_frame[13] = 0x00U;
    uint8_t arp_frame[20] = {};
    arp_frame[12] = 0x08U;
    arp_frame[13] = 0x06U;
    check(mb_bpf_eval(prog, MB_ARRAY_LEN(prog), (mb_span_t){ ipv4_frame, sizeof(ipv4_frame) },
                      20U) == 65535U,
          "bpf accepts ipv4");
    check(mb_bpf_eval(prog, MB_ARRAY_LEN(prog), (mb_span_t){ arp_frame, sizeof(arp_frame) },
                      20U) == 0U,
          "bpf rejects arp");
    /* Reject out-of-bounds jump & divide-by-zero */
    mb_bpf_insn_t bad_bpf[] = { { .code = 0x34U, .k = 0U }, { .code = 0x06U, .k = 0U } };
    check(!mb_bpf_validate(bad_bpf, MB_ARRAY_LEN(bad_bpf)), "bpf rejects div-by-zero");
}

/* ---- 11. lib/tcp RFC 9293 + NewReno & CUBIC under loss & reordering ---- */

typedef struct {
    bool used;
    bool to_server;
    uint64_t deliver_ms;
    mb_tcp_hdr_t hdr;
    uint16_t len;
    uint8_t data[1500];
} sim_pkt_t;

typedef struct {
    sim_pkt_t q[128];
    uint64_t now_ms;
    uint32_t rng;
    uint32_t drop_pct;
    uint32_t reorder_pct;
    bool dir_to_server;
    uint32_t dropped;
    uint32_t reordered;
} sim_wire_t;

static uint32_t sim_rand(sim_wire_t *w) {
    w->rng = w->rng * 1664525U + 1013904223U;
    return (w->rng >> 16) & 0x7fffU;
}

static void sim_emit(void *ctx, const mb_tcp_hdr_t *hdr, const uint8_t *payload, size_t len) {
    sim_wire_t *w = (sim_wire_t *)ctx;
    if (w->drop_pct > 0U && (sim_rand(w) % 100U) < w->drop_pct) {
        w->dropped++;
        return;
    }
    uint64_t delay = 5ULL;
    if (w->reorder_pct > 0U && (sim_rand(w) % 100U) < w->reorder_pct) {
        delay = 35ULL;
        w->reordered++;
    }
    for (size_t i = 0U; i < MB_ARRAY_LEN(w->q); i++) {
        if (!w->q[i].used) {
            w->q[i].used = true;
            w->q[i].to_server = w->dir_to_server;
            w->q[i].deliver_ms = w->now_ms + delay;
            w->q[i].hdr = *hdr;
            w->q[i].len = (uint16_t)len;
            if (payload != nullptr && len > 0U) {
                memcpy(w->q[i].data, payload, len);
            }
            return;
        }
    }
}

static void run_tcp_sim(const mb_tcp_cc_ops_t *cc_ops, uint32_t drop_pct, uint32_t reorder_pct,
                        const char *label) {
    mb_tcp_conn_t *cli = calloc(1U, sizeof(mb_tcp_conn_t));
    mb_tcp_conn_t *srv = calloc(1U, sizeof(mb_tcp_conn_t));
    sim_wire_t *w = calloc(1U, sizeof(sim_wire_t));
    check(cli != nullptr && srv != nullptr && w != nullptr, "tcp sim alloc");

    mb_tcp_init(cli, 40000U, 80U, 0x10000000U, 1460U, cc_ops);
    mb_tcp_init(srv, 80U, 40000U, 0x20000000U, 1460U, cc_ops);
    srv->state = MB_TCP_LISTEN;
    w->rng = 0x12345678U ^ (drop_pct * 7919U);
    w->drop_pct = drop_pct;
    w->reorder_pct = reorder_pct;

    w->dir_to_server = true;
    mb_tcp_connect(cli, 10ULL, sim_emit, w);

    const size_t total = 131072U;
    uint8_t *tx_buf = malloc(total);
    uint8_t *rx_buf = calloc(1U, total);
    check(tx_buf != nullptr && rx_buf != nullptr, "tcp payload alloc");
    for (size_t i = 0U; i < total; i++) {
        tx_buf[i] = (uint8_t)((i * 31U + 17U) & 0xffU);
    }

    size_t sent = 0U;
    size_t recvd = 0U;
    bool cli_closed = false;
    bool srv_closed = false;

    for (uint64_t t = 10ULL; t < 180000ULL; t += 10ULL) {
        w->now_ms = t;
        /* Deliver ready packets */
        for (size_t i = 0U; i < MB_ARRAY_LEN(w->q); i++) {
            if (w->q[i].used && w->q[i].deliver_ms <= t) {
                sim_pkt_t pkt = w->q[i];
                w->q[i].used = false;
                if (pkt.to_server) {
                    w->dir_to_server = false;
                    if (srv->state == MB_TCP_LISTEN && (pkt.hdr.flags & MB_TCP_SYN) != 0U) {
                        mb_tcp_accept_syn(srv, &pkt.hdr, t, sim_emit, w);
                    } else {
                        mb_tcp_input(srv, &pkt.hdr, (mb_span_t){ pkt.data, pkt.len }, t, sim_emit,
                                     w);
                    }
                } else {
                    w->dir_to_server = true;
                    mb_tcp_input(cli, &pkt.hdr, (mb_span_t){ pkt.data, pkt.len }, t, sim_emit, w);
                }
            }
        }
        /* Pump send/recv */
        if (cli->state == MB_TCP_ESTABLISHED && sent < total) {
            w->dir_to_server = true;
            sent += mb_tcp_send(cli, tx_buf + sent, total - sent, t, sim_emit, w);
        } else if (cli->state == MB_TCP_ESTABLISHED && sent == total && !cli_closed) {
            w->dir_to_server = true;
            mb_tcp_shutdown_wr(cli, t, sim_emit, w);
            cli_closed = true;
        }
        if (recvd < total) {
            w->dir_to_server = false;
            recvd += mb_tcp_recv(srv, rx_buf + recvd, total - recvd, false, t, sim_emit, w);
        }
        if (mb_tcp_can_recv_eof(srv) && !srv_closed) {
            w->dir_to_server = false;
            mb_tcp_shutdown_wr(srv, t, sim_emit, w);
            srv_closed = true;
        }
        w->dir_to_server = true;
        mb_tcp_tick(cli, t, sim_emit, w);
        w->dir_to_server = false;
        mb_tcp_tick(srv, t, sim_emit, w);

        if (recvd == total && mb_tcp_is_closed(cli) && mb_tcp_is_closed(srv)) {
            break;
        }
    }

    check(sent == total && recvd == total && memcmp(tx_buf, rx_buf, total) == 0, label);
    check(mb_tcp_is_closed(cli) && mb_tcp_is_closed(srv), "tcp clean close");
    free(tx_buf);
    free(rx_buf);
    free(cli);
    free(srv);
    free(w);
}

static void test_tcp(void) {
    run_tcp_sim(&mb_tcp_cc_newreno, 0U, 0U, "tcp newreno lossless 128KiB");
    run_tcp_sim(&mb_tcp_cc_cubic, 0U, 0U, "tcp cubic lossless 128KiB");
    run_tcp_sim(&mb_tcp_cc_newreno, 5U, 5U, "tcp newreno 5% loss + 5% reorder");
    run_tcp_sim(&mb_tcp_cc_cubic, 5U, 5U, "tcp cubic 5% loss + 5% reorder");
}

static uint64_t g_test_aml_reg = 0x55AAULL;

static bool test_aml_read(void *ctx, enum mb_aml_region_space space, uint64_t addr,
                          uint8_t bit_width, uint64_t *out) {
    (void)ctx;
    (void)bit_width;
    if (space == MB_AML_SPACE_MEMORY && addr == 0xFE000000ULL) {
        *out = g_test_aml_reg;
        return true;
    }
    *out = 0ULL;
    return true;
}

static bool test_aml_write(void *ctx, enum mb_aml_region_space space, uint64_t addr,
                           uint8_t bit_width, uint64_t val) {
    (void)ctx;
    (void)bit_width;
    if (space == MB_AML_SPACE_MEMORY && addr == 0xFE000000ULL) {
        g_test_aml_reg = val;
        return true;
    }
    return true;
}

static void test_aml(void) {
    mb_aml_state_t *st = (mb_aml_state_t *)calloc(1, sizeof(*st));
    check(st != nullptr, "aml alloc");
    mb_aml_ops_t ops = { .read_region = test_aml_read, .write_region = test_aml_write };
    mb_aml_init(st, &ops);

    static const uint8_t k_aml[] = {
        0x10, 0x3b, '\\', '_', 'S', 'B', '_', /* Scope(\_SB_) */
        0x5b, 0x82, 0x33, 'P', 'C', 'I', '0', /* Device(PCI0) */
        0x08, '_', 'H', 'I', 'D', 0x0c, 0x41, 0xd0, 0x0a, 0x08,
        0x5b, 0x80, 'R', 'E', 'G', '0', 0x00, 0x0c, 0x00, 0x00, 0x00, 0xfe, 0x0a, 0x10,
        0x5b, 0x81, 0x0b, 'R', 'E', 'G', '0', 0x00, 'V', 'A', 'L', '0', 0x10,
        0x14, 0x0c, '_', 'S', 'T', 'A', 0x00, 0x70, 0x0a, 0x0f, 0x60, 0xa4, 0x60,
    };
    uint8_t aml_buf[sizeof(k_aml)];
    memcpy(aml_buf, k_aml, sizeof(k_aml));
    aml_buf[1] = (uint8_t)(sizeof(k_aml) - 1U);
    aml_buf[9] = (uint8_t)(sizeof(k_aml) - 9U);

    check(mb_is_ok(mb_aml_load_termlist(st, 0U, (mb_span_t){ aml_buf, sizeof(aml_buf) })),
          "aml load termlist");

    char hid[8] = {};
    mb_aml_decode_eisa_id(0x080AD041U, hid);
    check(strcmp(hid, "PNP0A08") == 0, "aml decode EISA PNP0A08");

    uint16_t devs[4] = {};
    size_t nd = mb_aml_find_devices(st, "PNP0A08", devs, 4U);
    check(nd == 1U, "aml find PNP0A08");

    mb_aml_val_t sta = {};
    check(mb_is_ok(mb_aml_eval(st, devs[0], "_STA", nullptr, 0U, &sta)) && sta.intval == 0x0fULL,
          "aml eval _STA == 0x0f");

    mb_aml_val_t regv = {};
    check(mb_is_ok(mb_aml_eval(st, devs[0], "VAL0", nullptr, 0U, &regv)) &&
              regv.intval == 0x55AAULL,
          "aml opregion field read");

    static const uint8_t k_crs[] = {
        0x86, 0x09, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x00,
        0x89, 0x06, 0x00, 0x03, 0x01, 42,   0x00, 0x00, 0x00,
        0x79, 0x00,
    };
    mb_aml_res_t res[4] = {};
    size_t nr = mb_aml_decode_crs((mb_span_t){ k_crs, sizeof(k_crs) }, res, 4U);
    check(nr == 2U && res[0].kind == MB_AML_RES_MEM && res[0].base == 0x10000000ULL &&
              res[0].length == 0x1000ULL && res[1].kind == MB_AML_RES_IRQ && res[1].irq == 42U,
          "aml _CRS decode");

    free(st);
}

static void test_sched(void) {
    mb_sched_cpu_info_t cpus[4] = {
        { .cpu_id = 0, .cluster_id = 0, .cls = MB_CPU_CLASS_PERF, .base_capacity = 1024, .thermal_ceiling = 1024, .isa_features = 0x3, .online = true },
        { .cpu_id = 1, .cluster_id = 0, .cls = MB_CPU_CLASS_PERF, .base_capacity = 1024, .thermal_ceiling = 1024, .isa_features = 0x3, .online = true },
        { .cpu_id = 2, .cluster_id = 1, .cls = MB_CPU_CLASS_EFF,  .base_capacity = 512,  .thermal_ceiling = 512,  .isa_features = 0x1, .online = true },
        { .cpu_id = 3, .cluster_id = 1, .cls = MB_CPU_CLASS_EFF,  .base_capacity = 512,  .thermal_ceiling = 512,  .isa_features = 0x1, .online = true },
    };

    mb_sched_task_info_t heavy = { .base_prio = 128, .util_avg = 900, .last_cpu = 2 };
    uint32_t c_heavy = mb_sched_pick_cpu(cpus, 4U, &heavy);
    check(c_heavy == 0U || c_heavy == 1U, "sched heavy -> P-core");

    mb_sched_task_info_t light = { .base_prio = 128, .util_avg = 128, .last_cpu = 0 };
    uint32_t c_light = mb_sched_pick_cpu(cpus, 4U, &light);
    check(c_light == 2U || c_light == 3U, "sched light -> E-core");

    cpus[0].thermal_ceiling = 300U;
    heavy.last_cpu = 0U;
    check(mb_sched_pick_cpu(cpus, 4U, &heavy) == 1U, "sched thermal throttle avoids CPU 0");
    cpus[0].thermal_ceiling = 1024U;

    light.required_isa = 0x2ULL;
    uint32_t c_isa = mb_sched_pick_cpu(cpus, 4U, &light);
    check(c_isa == 0U || c_isa == 1U, "sched ISA feature filter");

    check(mb_sched_effective_prio(128U, 1000U, 10U) < 128U, "sched interactive boost");
    check(mb_sched_effective_prio(128U, 10U, 1000U) > 128U, "sched batch penalty");

    cpus[2].load_nr = 1U;
    check(mb_sched_pick_steal_donor(cpus, 4U, 0U) == 2U, "sched misfit steal from E-core");
}

typedef struct {
    uint32_t ups;
    uint32_t downs;
    uint32_t pre_downs;
    int32_t fail_on_id;
    uint32_t last_down_ids[16];
    size_t down_log_n;
} test_pwr_ctx_t;

static mb_errno_t test_pwr_up(void *ctx, const mb_power_step_t *st) {
    test_pwr_ctx_t *pc = (test_pwr_ctx_t *)ctx;
    if (pc->fail_on_id >= 0 && (uint32_t)pc->fail_on_id == st->id) {
        return MB_EIO;
    }
    pc->ups++;
    return MB_OK;
}

static void test_pwr_down(void *ctx, const mb_power_step_t *st) {
    test_pwr_ctx_t *pc = (test_pwr_ctx_t *)ctx;
    pc->downs++;
    if (pc->down_log_n < 16U) {
        pc->last_down_ids[pc->down_log_n++] = st->id;
    }
}

static void test_pwr_pre_down(void *ctx, uint16_t id) {
    test_pwr_ctx_t *pc = (test_pwr_ctx_t *)ctx;
    (void)id;
    pc->pre_downs++;
}

static void test_power(void) {
    /* 1. Power islands: dependencies, shared step refcounting, break-even timers, rollback. */
    test_pwr_ctx_t pc = { .fail_on_id = -1 };
    mb_power_step_ops_t ops = {
        .step_up = test_pwr_up,
        .step_down = test_pwr_down,
        .pre_power_down = test_pwr_pre_down,
    };
    mb_island_mgr_t mgr;
    mb_island_mgr_init(&mgr, &ops, &pc);

    mb_island_desc_t d_soc = {
        .name = "soc",
        .parent_id = MB_ISLAND_NONE,
        .breakeven_us = 1000ULL,
        .active_mw = 1000U,
        .idle_mw = 200U,
        .step_count = 1U,
        .steps = { { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 10U } },
    };
    uint16_t id_soc = MB_ISLAND_NONE;
    check(mb_is_ok(mb_island_register(&mgr, &d_soc, &id_soc)) && id_soc == 0U, "power reg soc");

    mb_island_desc_t d_gpu = {
        .name = "gpu",
        .parent_id = id_soc,
        .breakeven_us = 500ULL,
        .active_mw = 4000U,
        .idle_mw = 800U,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 20U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 4U, .id = 99U },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 21U },
        },
    };
    mb_island_desc_t d_npu = {
        .name = "npu",
        .parent_id = id_soc,
        .breakeven_us = 500ULL,
        .active_mw = 3000U,
        .idle_mw = 600U,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 30U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 4U, .id = 99U },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 31U },
        },
    };
    uint16_t id_gpu = MB_ISLAND_NONE, id_npu = MB_ISLAND_NONE;
    check(mb_is_ok(mb_island_register(&mgr, &d_gpu, &id_gpu)), "power reg gpu");
    check(mb_is_ok(mb_island_register(&mgr, &d_npu, &id_npu)), "power reg npu");

    check(mb_is_ok(mb_island_hold_sync(&mgr, id_gpu, 100ULL)), "power hold gpu");
    check(pc.ups == 4U && mgr.shared_refs[4] == 1U && mgr.islands[id_soc].hold_count == 1U,
          "power gpu+soc up");

    check(mb_is_ok(mb_island_hold_sync(&mgr, id_npu, 110ULL)), "power hold npu");
    check(pc.ups == 6U && mgr.shared_refs[4] == 2U && mgr.islands[id_soc].hold_count == 2U,
          "power shared clock ref=2");

    check(mb_is_ok(mb_island_release_at(&mgr, id_gpu, 200ULL)), "power release gpu");
    check(mgr.islands[id_gpu].state == MB_ISLAND_IDLE_WAIT, "power gpu idle wait");
    check(mb_is_ok(mb_island_hold_sync(&mgr, id_gpu, 400ULL)), "power cancel breakeven");
    check(mgr.islands[id_gpu].state == MB_ISLAND_ON && mgr.islands[id_gpu].cancel_count == 1U &&
              pc.ups == 6U && pc.downs == 0U,
          "power breakeven cancel zero hw");

    check(mb_is_ok(mb_island_release_at(&mgr, id_gpu, 500ULL)), "power release gpu 2");
    check(mb_island_tick(&mgr, 999ULL) == 0U, "power not expired yet");
    check(mb_island_tick(&mgr, 1000ULL) == 1U, "power gpu expired off");
    check(mgr.islands[id_gpu].state == MB_ISLAND_OFF && mgr.shared_refs[4] == 1U && pc.downs == 2U,
          "power shared clock still active for npu");

    check(mb_is_ok(mb_island_release_at(&mgr, id_npu, 1100ULL)), "power release npu");
    check(mb_island_tick(&mgr, 1600ULL) == 1U && mgr.shared_refs[4] == 0U, "power npu off ref=0");
    check(mgr.islands[id_soc].state == MB_ISLAND_IDLE_WAIT, "power soc now idle wait");
    check(mb_island_tick(&mgr, 2600ULL) == 1U && mgr.islands[id_soc].state == MB_ISLAND_OFF,
          "power soc off after child");

    pc.fail_on_id = 21;
    pc.down_log_n = 0U;
    check(mb_island_hold_sync(&mgr, id_gpu, 3000ULL).code == MB_EIO.code, "power step fail");
    check(mgr.islands[id_gpu].state == MB_ISLAND_FAILED && mgr.islands[id_gpu].failed_step == 2U &&
              mgr.shared_refs[4] == 0U && pc.down_log_n >= 2U && pc.last_down_ids[0] == 99U &&
              pc.last_down_ids[1] == 20U,
          "power exact reverse rollback");
    check(mb_island_hold_sync(&mgr, id_gpu, 3100ULL).code == MB_EIO.code, "power failed rejects hold");
    pc.fail_on_id = -1;
    check(mb_is_ok(mb_island_reset_failed(&mgr, id_gpu)), "power reset failed");
    check(mb_is_ok(mb_island_hold_sync(&mgr, id_gpu, 3200ULL)), "power recover after reset");

    /* 2. SCMI v2.0 reply validator & decoders. */
    uint32_t good_rep[4] = { 0x00045406U, 0U, 45000U, 0U };
    mb_scmi_reply_t rep = {};
    check(mb_is_ok(mb_scmi_validate_reply(good_rep, 4U, 0x00045406U, 16U, &rep)), "scmi valid");
    int32_t mc = 0;
    check(mb_is_ok(mb_scmi_decode_sensor_mc(&rep, &mc)) && mc == 45000, "scmi sensor 45C");
    check(mb_scmi_validate_reply(good_rep, 4U, 0x00045407U, 16U, &rep).code == MB_EPROTO.code,
          "scmi hdr mismatch");
    check(mb_scmi_validate_reply(good_rep, 4U, 0x00045406U, 4U, &rep).code == MB_EPROTO.code,
          "scmi truncated");
    uint32_t bad_temp[4] = { 0x00045406U, 0U, 999999U, 0U };
    check(mb_is_ok(mb_scmi_validate_reply(bad_temp, 4U, 0x00045406U, 16U, &rep)) &&
              mb_scmi_decode_sensor_mc(&rep, &mc).code == MB_ERANGE.code,
          "scmi out-of-range temp rejected");

    /* 3. Unified thermal group PID & cross-engine budget split + critical trip. */
    static const mb_opp_t opps[4] = {
        { .freq_khz = 800000U, .voltage_mv = 700U, .power_mw = 1000U, .capacity = 320U },
        { .freq_khz = 1400000U, .voltage_mv = 800U, .power_mw = 2500U, .capacity = 600U },
        { .freq_khz = 2000000U, .voltage_mv = 900U, .power_mw = 4500U, .capacity = 850U },
        { .freq_khz = 2600000U, .voltage_mv = 1000U, .power_mw = 7000U, .capacity = 1024U },
    };
    mb_thermal_group_t grp;
    mb_thermal_group_init(&grp, "sky1-pkg", 70000, 85000, 95000, 12000U, 4000U, 15000U);
    (void)mb_thermal_group_add_sensor(&grp, "cpu", 0U, 45000, nullptr);
    (void)mb_thermal_group_add_sensor(&grp, "gpu", 1U, 42000, nullptr);
    mb_perf_domain_t d = {};
    mb_perf_domain_init(&d, "cpu-big", MB_ENG_CPU_PERF, MB_ISLAND_NONE, 0U, 400U, opps, 4U);
    d.demand_pct = 100U;
    (void)mb_thermal_group_add_domain(&grp, &d, nullptr);
    mb_perf_domain_init(&d, "gpu", MB_ENG_GPU, MB_ISLAND_NONE, 1U, 300U, opps, 4U);
    d.demand_pct = 100U;
    (void)mb_thermal_group_add_domain(&grp, &d, nullptr);
    mb_perf_domain_init(&d, "npu", MB_ENG_NPU, MB_ISLAND_NONE, 2U, 200U, opps, 4U);
    d.demand_pct = 100U;
    (void)mb_thermal_group_add_domain(&grp, &d, nullptr);

    mb_thermal_group_step(&grp, nullptr);
    check(grp.allocated_mw <= grp.group_budget_mw && grp.state == MB_THERM_NORMAL,
          "thermal normal within budget");

    (void)mb_thermal_group_update_sensor(&grp, 0U, 78000, true);
    mb_thermal_group_step(&grp, nullptr);
    check(grp.state == MB_THERM_PASSIVE && grp.allocated_mw <= grp.group_budget_mw &&
              grp.fan_pct >= 50U && grp.poll_interval_ms == 25U,
          "thermal passive throttle + fan");

    (void)mb_thermal_group_update_sensor(&grp, 1U, 0, false);
    mb_thermal_group_step(&grp, nullptr);
    check(grp.state == MB_THERM_HOT && grp.fan_pct == 100U && grp.group_budget_mw == 4000U,
          "thermal sensor fault fail-safe");

    (void)mb_thermal_group_update_sensor(&grp, 1U, 96000, true);
    mb_thermal_group_step(&grp, nullptr);
    check(grp.emergency_shutdown && grp.state == MB_THERM_CRITICAL && grp.domains[0].cur_opp == 0U,
          "thermal critical trip latched");
}

static void test_accel(void) {
    /* 1. Pixel format FourCC & overflow-safe surface math. */
    uint64_t bytes = 0ULL;
    check(mb_is_ok(mb_format_validate_surface(MB_FMT_XRGB8888, 1920U, 1080U, 0U, &bytes)) &&
              bytes == 1920ULL * 1080ULL * 4ULL,
          "XRGB8888 1080p size");
    check(mb_is_ok(mb_format_validate_surface(MB_FMT_NV12, 1920U, 1080U, 0U, &bytes)) &&
              bytes == 1920ULL * 1080ULL * 3ULL / 2ULL,
          "NV12 1080p size");
    check(mb_is_err(mb_format_validate_surface(MB_FMT_NV12, 1921U, 1080U, 0U, &bytes)),
          "NV12 rejects odd width");

    /* 2. EDID 1.3/1.4 parser + checksum + DP link calculator. */
    uint8_t edid[128] = {};
    static const uint8_t hdr[8] = { 0x00U, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0x00U };
    memcpy(edid, hdr, 8U);
    /* Mfg "MBD" -> M=13(01101), B=2(00010), D=4(00100) => 0x3444 */
    edid[8] = 0x34U;
    edid[9] = 0x44U;
    edid[10] = 0x34U;
    edid[11] = 0x12U;
    edid[18] = 1U;
    edid[19] = 4U;
    /* DTD #0: 1920x1080 @ 60Hz (pclk=14850 * 10kHz, htotal=2200, vtotal=1125) */
    edid[54] = (uint8_t)(14850U & 0xffU);
    edid[55] = (uint8_t)(14850U >> 8);
    edid[56] = (uint8_t)(1920U & 0xffU);
    edid[57] = (uint8_t)(280U & 0xffU);
    edid[58] = (uint8_t)(((1920U >> 8) << 4) | (280U >> 8));
    edid[59] = (uint8_t)(1080U & 0xffU);
    edid[60] = (uint8_t)(45U & 0xffU);
    edid[61] = (uint8_t)(((1080U >> 8) << 4) | (45U >> 8));
    uint8_t sum = 0U;
    for (size_t i = 0U; i < 127U; i++) {
        sum = (uint8_t)(sum + edid[i]);
    }
    edid[127] = (uint8_t)(0U - sum);
    mb_edid_info_t ei = {};
    check(mb_is_ok(mb_edid_parse(edid, sizeof(edid), &ei)) && ei.width == 1920U &&
              ei.height == 1080U && ei.refresh_mhz == 60000U && strcmp(ei.mfg, "MBD") == 0,
          "EDID 1.4 1080p60 parse");
    edid[127] ^= 1U;
    check(mb_edid_parse(edid, sizeof(edid), &ei).code == MB_EIO.code, "EDID bad checksum rejected");

    mb_dp_link_cfg_t dp = {};
    check(mb_is_ok(mb_dp_calc_link(148500U, 24U, 4U, 8100U, &dp)) && dp.lanes >= 1U &&
              dp.capacity_kbps >= dp.required_kbps,
          "DP link math 1080p60");

    /* 3. KMS atomic validator. */
    mb_kms_atomic_req_t req = {};
    req.crtc_count = 1U;
    req.plane_count = 1U;
    req.crtcs[0] = (mb_kms_crtc_req_t){
        .crtc_id = 31U, .active = true, .mode_w = 1920U, .mode_h = 1080U, .refresh_mhz = 60000U
    };
    req.planes[0] = (mb_kms_plane_req_t){
        .plane_id = 61U,
        .crtc_id = 31U,
        .fb_id = 100U,
        .type = MB_DRM_PLANE_PRIMARY,
        .fourcc = MB_FMT_XRGB8888,
        .fb_w = 1920U,
        .fb_h = 1080U,
        .fb_pitch = 1920U * 4U,
        .fb_buf_bytes = 1920ULL * 1080ULL * 4ULL,
        .src_w = 1920U,
        .src_h = 1080U,
        .crtc_w = 1920U,
        .crtc_h = 1080U,
    };
    check(mb_is_ok(mb_kms_atomic_check(&req)), "KMS atomic valid commit");
    req.planes[0].fb_buf_bytes = 4096ULL;
    check(mb_is_err(mb_kms_atomic_check(&req)), "KMS atomic undersized buffer rejected");

    /* 4. Fence completer single-use & abandon auto-fail. */
    mb_fence_core_t f1 = {};
    mb_fence_completer_core_t c1 = {};
    mb_fence_core_init(&f1, 1U, 1ULL, &c1);
    check(mb_fence_core_signal(&c1, 1234ULL) && !mb_fence_core_signal(&c1, 5678ULL) &&
              mb_fence_core_state(&f1) == MB_FENCE_SIGNALLED,
          "fence signal single-use");
    mb_fence_core_t f2 = {};
    mb_fence_completer_core_t c2 = {};
    mb_fence_core_init(&f2, 1U, 2ULL, &c2);
    mb_fence_completer_core_drop(&c2, 9999ULL);
    check(mb_fence_core_state(&f2) == MB_FENCE_FAILED &&
              mb_fence_core_error(&f2).code == MB_ECANCELED.code,
          "abandoned fence completer auto-fails");

    /* 5. Wound/Wait multi-buffer lock ticket ordering. */
    mb_ww_lock_core_t lA, lB;
    mb_ww_lock_core_init(&lA);
    mb_ww_lock_core_init(&lB);
    mb_ww_ctx_t old_ctx, young_ctx;
    mb_ww_ctx_init(&old_ctx, 10ULL, 1U);
    mb_ww_ctx_init(&young_ctx, 20ULL, 2U);
    check(mb_is_ok(mb_ww_lock_core_try(&lA, &old_ctx)), "ww old acquires A");
    check(mb_is_ok(mb_ww_lock_core_try(&lB, &young_ctx)), "ww young acquires B");
    check(mb_ww_lock_core_try(&lB, &old_ctx).code == MB_EBUSY.code, "ww old waits on younger B");
    check(mb_ww_lock_core_try(&lA, &young_ctx).code == MB_EDEADLK.code,
          "ww young wounded by older A");
    mb_ww_lock_core_unlock(&lB, &young_ctx);
    check(mb_is_ok(mb_ww_lock_core_try(&lB, &old_ctx)), "ww old acquires B after young unwinds");

    /* 6. Sky1 display component aggregator & heterogeneous QoS degradation. */
    mb_comp_agg_t agg;
    mb_comp_agg_init(&agg);
    uint8_t i0 = 0U, i1 = 0U, i2 = 0U;
    check(mb_is_ok(mb_comp_agg_require(&agg, "dpu", &i0)) &&
              mb_is_ok(mb_comp_agg_require(&agg, "dptx", &i1)) &&
              mb_is_ok(mb_comp_agg_require(&agg, "panel", &i2)),
          "comp_agg require 3");
    check(!mb_comp_agg_attach(&agg, i0) && !mb_comp_agg_attach(&agg, i1) &&
              mb_comp_agg_attach(&agg, i2) && mb_comp_agg_is_bound(&agg),
          "comp_agg binds when all 3 ready");
    check(mb_comp_agg_begin_detach(&agg, i1) && !mb_comp_agg_is_bound(&agg),
          "comp_agg tears down on single member detach");
    mb_comp_agg_finish_detach(&agg);

    mb_hetero_qos_t q_nom = {}, q_deg = {};
    mb_hetero_eval_qos(15000U, 15000U, 48000, false, &q_nom);
    mb_hetero_eval_qos(5000U, 15000U, 83000, false, &q_deg);
    check(q_nom.tier == MB_QOS_NOMINAL && q_nom.fps_cap == 60U &&
              q_deg.tier == MB_QOS_DEGRADED && q_deg.fps_cap == 24U,
          "hetero thermal QoS graceful degradation");
}

static void test_input(void) {
    /* 1. Evdev ring & SYN_DROPPED overflow marker. */
    mb_ev_ring_t ring;
    mb_ev_ring_init(&ring);
    check(mb_ev_ring_empty(&ring), "ev ring initially empty");
    for (uint32_t i = 0U; i < MB_EV_RING_CAP + 5U; i++) {
        mb_evdev_event_t ev = {
            .time_ns = (uint64_t)i * 1000ULL,
            .type = MB_EV_KEY,
            .code = (uint16_t)(30U + (i % 10U)),
            .value = 1,
        };
        mb_ev_ring_push(&ring, &ev);
    }
    mb_evdev_event_t first = {};
    check(ring.dropped == 5ULL && mb_ev_ring_pop(&ring, &first) && first.type == MB_EV_SYN &&
              first.code == MB_SYN_DROPPED,
          "ev ring overflow emits SYN_DROPPED");

    /* 2. USB HID keycode -> evdev KEY_* & ASCII mapping. */
    check(mb_hid_usage_to_evdev_key(0x04U) == 30U && mb_hid_usage_to_evdev_key(0x28U) == 28U,
          "HID A/Enter -> evdev");
    check(mb_evdev_key_to_ascii(30U, false, false) == 'a' &&
              mb_evdev_key_to_ascii(30U, true, false) == 'A' &&
              mb_evdev_key_to_ascii(46U, false, true) == 0x03U,
          "evdev key -> ASCII / Ctrl-C");

    /* 3. Boot keyboard & boot mouse decoders. */
    uint8_t prev_k[8] = {}, cur_k[8] = { 0x02U /* LShift */, 0U, 0x04U /* A */, 0U, 0U, 0U, 0U, 0U };
    mb_evdev_event_t evs[16] = {};
    size_t n = mb_hid_decode_boot_kbd(prev_k, cur_k, 100ULL, evs, 16U);
    check(n == 3U && evs[0].code == 42U && evs[1].code == 30U && evs[2].type == MB_EV_SYN,
          "boot kbd shift+A decode");

    uint8_t mb_prev = 0U, mb_next = 0U;
    uint8_t mrep[4] = { 0x01U /* LMB */, (uint8_t)(int8_t)-5, 12U, 1U };
    n = mb_hid_decode_boot_mouse(mb_prev, mrep, 4U, 200ULL, &mb_next, evs, 16U);
    check(mb_next == 0x01U && n == 5U && evs[0].code == MB_BTN_LEFT && evs[1].code == MB_REL_X &&
              evs[1].value == -5 && evs[2].code == MB_REL_Y && evs[2].value == 12 &&
              evs[3].code == MB_REL_WHEEL && evs[4].type == MB_EV_SYN,
          "boot mouse decode");

    /* 4. USB HID Gamepad Report Descriptor parse & decode (sticks + hat + buttons). */
    static const uint8_t k_gp_rdesc[] = {
        0x05, 0x01,       /* Usage Page (Generic Desktop) */
        0x09, 0x05,       /* Usage (Game Pad) */
        0xa1, 0x01,       /* Collection (Application) */
        0x09, 0x30,       /*   Usage (X) */
        0x09, 0x31,       /*   Usage (Y) */
        0x15, 0x81,       /*   Logical Min (-127) */
        0x25, 0x7f,       /*   Logical Max (127) */
        0x75, 0x08,       /*   Report Size (8) */
        0x95, 0x02,       /*   Report Count (2) */
        0x81, 0x02,       /*   Input (Data,Var,Abs) */
        0x09, 0x39,       /*   Usage (Hat switch) */
        0x15, 0x00,       /*   Logical Min (0) */
        0x25, 0x07,       /*   Logical Max (7) */
        0x75, 0x04,       /*   Report Size (4) */
        0x95, 0x01,       /*   Report Count (1) */
        0x81, 0x02,       /*   Input (Data,Var,Abs) */
        0x05, 0x09,       /*   Usage Page (Button) */
        0x19, 0x01,       /*   Usage Min (1) */
        0x29, 0x04,       /*   Usage Max (4) */
        0x15, 0x00,       /*   Logical Min (0) */
        0x25, 0x01,       /*   Logical Max (1) */
        0x75, 0x01,       /*   Report Size (1) */
        0x95, 0x04,       /*   Report Count (4) */
        0x81, 0x02,       /*   Input (Data,Var,Abs) */
        0xc0,             /* End Collection */
    };
    mb_hid_rdesc_t rd = {};
    check(mb_is_ok(mb_hid_rdesc_parse(k_gp_rdesc, sizeof(k_gp_rdesc), &rd)) &&
              rd.kind == MB_INPUT_KIND_GAMEPAD && rd.field_count == 3U,
          "HID gamepad rdesc parse");
    uint8_t gp_rep[3] = { (uint8_t)(int8_t)-40, 60U, (uint8_t)(2U /* East hat */ | (0x05U << 4)) };
    n = mb_hid_decode_report(&rd, gp_rep, sizeof(gp_rep), 300ULL, evs, 16U);
    check(n >= 8U && evs[0].code == MB_ABS_X && evs[0].value == -40 && evs[1].code == MB_ABS_Y &&
              evs[1].value == 60 && evs[2].code == MB_ABS_HAT0X && evs[2].value == 1 &&
              evs[4].code == MB_BTN_SOUTH && evs[4].value == 1,
          "HID gamepad report decode");

    /* 5. Touchpad/Digitizer report descriptor classification. */
    static const uint8_t k_tp_rdesc[] = {
        0x05, 0x0d, 0x09, 0x05, 0xa1, 0x01,
        0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
        0x75, 0x07, 0x95, 0x01, 0x81, 0x03,
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x0f,
        0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xc0,
    };
    check(mb_is_ok(mb_hid_rdesc_parse(k_tp_rdesc, sizeof(k_tp_rdesc), &rd)) &&
              rd.kind == MB_INPUT_KIND_TOUCHPAD,
          "HID touchpad rdesc parse");
}

static void test_sound(void) {
    /* 1. PCM params & SETFRAGMENT validation. */
    mb_pcm_params_t pm = {};
    mb_pcm_params_default(&pm);
    check(mb_is_ok(mb_pcm_validate_params(&pm)) && mb_pcm_frame_bytes(pm.format, pm.channels) == 4U,
          "pcm default params");
    check(mb_is_ok(mb_pcm_apply_setfragment((4U << 16) | 10U, &pm)) && pm.frag_size == 1024U &&
              pm.frag_count == 4U,
          "pcm setfragment 4x1024");

    /* 2. PCM format conversions (U8, S16_LE, S16_BE, S24_LE, S32_LE) & integer volume/mix. */
    uint8_t u8_in[2] = { 0x00U, 0xffU };
    int16_t s16_out[4] = {};
    check(mb_pcm_convert_to_s16le(MB_AFMT_U8, 2U, u8_in, 2U, s16_out, 4U) == 2U &&
              s16_out[0] == -32768 && s16_out[1] == 32512,
          "pcm U8 -> S16_LE");

    int16_t mix_a[2] = { 25000, -25000 };
    int16_t mix_b[2] = { 20000, -20000 };
    mb_pcm_mix_s16le(mix_a, mix_b, 2U, 100U);
    check(mix_a[0] == 32767 && mix_a[1] == -32768, "pcm saturating integer mix clamp");

    int16_t vol_s[2] = { 10000, 10000 };
    mb_pcm_apply_volume_s16le(vol_s, 2U, 2U, 50U, 25U);
    check(vol_s[0] == 5000 && vol_s[1] == 2500, "pcm stereo integer volume");

    uint8_t s32_out[8] = {};
    check(mb_pcm_convert_from_s16le(MB_AFMT_S32_LE, vol_s, 2U, s32_out, sizeof(s32_out)) == 8U,
          "pcm S16_LE -> S32_LE");
    int16_t back[2] = {};
    check(mb_pcm_convert_to_s16le(MB_AFMT_S32_LE, 2U, s32_out, 8U, back, 2U) == 2U &&
              back[0] == 5000 && back[1] == 2500,
          "pcm S32_LE round-trip");

    /* 3. HDA format encoder, CORB verb builder, and pin config parser. */
    check(mb_hda_encode_fmt(48000U, 16U, 2U) == 0x0011U &&
              mb_hda_encode_fmt(44100U, 16U, 2U) == 0x4011U,
          "hda stream format encoding");
    check(mb_hda_make_verb(0U, 2U, 0xf00U, 0x00U) == 0x002f0000U, "hda 12-bit verb");
    mb_hda_pin_cfg_t pcfg = {};
    mb_hda_parse_pin_cfg(0x01014010U /* Jack Line-Out */, &pcfg);
    check(pcfg.is_output && !pcfg.is_input, "hda line-out pin parse");
    mb_hda_parse_pin_cfg(0x01a19020U /* Jack Mic-In */, &pcfg);
    check(pcfg.is_input && !pcfg.is_output, "hda mic-in pin parse");

    /* 4. USB Audio Class (UAC) descriptor parser. */
    static const uint8_t k_uac_cfg[] = {
        9, 2, 46, 0, 2, 1, 0, 0x80, 50,             /* Config */
        9, 4, 0, 0, 0, 0x01, 0x01, 0x00, 0,         /* AC interface */
        9, 4, 1, 1, 1, 0x01, 0x02, 0x00, 0,         /* AS alt 1 */
        11, 0x24, 0x02, 0x01, 2, 2, 16, 1, 0x80, 0xbb, 0x00, /* 48000Hz 16-bit stereo */
        7, 5, 0x01, 0x09, 0xc0, 0x00, 1,            /* Iso OUT EP1 mps=192 */
    };
    mb_uac_info_t uac = {};
    check(mb_is_ok(mb_uac_parse_config(k_uac_cfg, sizeof(k_uac_cfg), &uac)) && uac.valid &&
              uac.play_ep == 1U && uac.play_alt == 1U && uac.default_rate_hz == 48000U &&
              uac.channels == 2U && uac.bit_depth == 16U,
          "UAC descriptor parse");
}

static void wr16_le(uint8_t *p, uint16_t v) {
    memcpy(p, &v, sizeof(v));
}

static void wr32_le(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof(v));
}

static void wr64_le(uint8_t *p, uint64_t v) {
    memcpy(p, &v, sizeof(v));
}

static bool test_kld_resolve_cb(void *MB_NULLABLE ctx, const char *MB_NONNULL name,
                                uint64_t *MB_NONNULL out_addr) {
    (void)ctx;
    if (strcmp(name, "mb_logf") == 0) {
        *out_addr = 0xffffffff80201234ULL;
        return true;
    }
    return false;
}

static void build_synthetic_ko(uint8_t *buf, size_t cap, uint16_t mach, uint32_t rel_type,
                               uint32_t sym_rel_type, const char *ext_sym, uint8_t ext_bind) {
    memset(buf, 0, cap);
    buf[0] = 0x7fU;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2U;
    buf[5] = 1U;
    buf[6] = 1U;
    wr16_le(buf + 16U, 3U);
    wr16_le(buf + 18U, mach);
    wr32_le(buf + 20U, 1U);
    wr64_le(buf + 32U, 64ULL);
    wr16_le(buf + 54U, 56U);
    wr16_le(buf + 56U, 4U);

    uint8_t *ph = buf + 64U;
    wr32_le(ph + 0U, 1U);
    wr32_le(ph + 4U, 4U);
    wr64_le(ph + 8U, 0ULL);
    wr64_le(ph + 16U, 0ULL);
    wr64_le(ph + 32U, 0x800ULL);
    wr64_le(ph + 40U, 0x800ULL);

    ph += 56U;
    wr32_le(ph + 0U, 1U);
    wr32_le(ph + 4U, 5U);
    wr64_le(ph + 8U, 0x1000ULL);
    wr64_le(ph + 16U, 0x1000ULL);
    wr64_le(ph + 32U, 0x100ULL);
    wr64_le(ph + 40U, 0x100ULL);

    ph += 56U;
    wr32_le(ph + 0U, 1U);
    wr32_le(ph + 4U, 6U);
    wr64_le(ph + 8U, 0x2000ULL);
    wr64_le(ph + 16U, 0x2000ULL);
    wr64_le(ph + 32U, 0x400ULL);
    wr64_le(ph + 40U, 0x600ULL);

    ph += 56U;
    wr32_le(ph + 0U, 2U);
    wr32_le(ph + 4U, 6U);
    wr64_le(ph + 8U, 0x2100ULL);
    wr64_le(ph + 16U, 0x2100ULL);
    wr64_le(ph + 32U, 16ULL * 12ULL);
    wr64_le(ph + 40U, 16ULL * 12ULL);

    wr32_le(buf + 0x300U, 1U);
    wr32_le(buf + 0x304U, 3U);

    buf[0x340U] = '\0';
    memcpy(buf + 0x341U, "mb_module_desc", 15U);
    size_t ext_off = 1U + 15U;
    memcpy(buf + 0x340U + ext_off, ext_sym, strlen(ext_sym) + 1U);

    uint8_t *s1 = buf + 0x400U + 24U;
    wr32_le(s1 + 0U, 1U);
    s1[4U] = (1U << 4) | 1U;
    wr16_le(s1 + 6U, 3U);
    wr64_le(s1 + 8U, 0x2000ULL);
    wr64_le(s1 + 16U, 64ULL);

    uint8_t *s2 = buf + 0x400U + 48U;
    wr32_le(s2 + 0U, (uint32_t)ext_off);
    s2[4U] = (uint8_t)(((uint32_t)ext_bind << 4) | 2U);
    wr16_le(s2 + 6U, 0U);

    uint8_t *r0 = buf + 0x500U;
    wr64_le(r0 + 0U, 0x2020ULL);
    wr64_le(r0 + 8U, (uint64_t)rel_type);
    wr64_le(r0 + 16U, 0x1010ULL);

    uint8_t *r1 = buf + 0x540U;
    wr64_le(r1 + 0U, 0x2028ULL);
    wr64_le(r1 + 8U, (2ULL << 32) | (uint64_t)sym_rel_type);
    wr64_le(r1 + 16U, 0ULL);

    uint8_t *d = buf + 0x2100U;
    const uint64_t dyn_kv[][2] = {
        { 4ULL, 0x300ULL },  { 5ULL, 0x340ULL },  { 10ULL, 0x80ULL }, { 6ULL, 0x400ULL },
        { 11ULL, 24ULL },    { 7ULL, 0x500ULL },  { 8ULL, 24ULL },    { 9ULL, 24ULL },
        { 23ULL, 0x540ULL }, { 2ULL, 24ULL },     { 20ULL, 7ULL },    { 0ULL, 0ULL },
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(dyn_kv); i++) {
        wr64_le(d + i * 16U, dyn_kv[i][0]);
        wr64_le(d + i * 16U + 8U, dyn_kv[i][1]);
    }
}

static void test_kld(void) {
    struct {
        uint16_t mach;
        uint32_t rel_t;
        uint32_t sym_t;
    } cases[3] = {
        { MB_EM_X86_64, MB_R_X86_64_RELATIVE, MB_R_X86_64_JUMP_SLOT },
        { MB_EM_AARCH64, MB_R_AARCH64_RELATIVE, MB_R_AARCH64_JUMP_SLOT },
        { MB_EM_RISCV, MB_R_RISCV_RELATIVE, MB_R_RISCV_JUMP_SLOT },
    };

    static uint8_t ko[0x3000];
    static uint8_t mapped[0x3000];
    for (size_t c = 0U; c < 3U; c++) {
        build_synthetic_ko(ko, sizeof(ko), cases[c].mach, cases[c].rel_t, cases[c].sym_t,
                           "mb_logf", 1U);
        mb_kld_image_plan_t plan = {};
        check(mb_is_ok(mb_kld_parse_elf((mb_span_t){ ko, sizeof(ko) }, cases[c].mach, &plan)),
              "kld parse_elf valid");
        check(plan.seg_count == 3U && plan.total_size == 0x3000ULL, "kld plan layout");
        check(mb_is_ok(mb_kld_copy_segments((mb_span_t){ ko, sizeof(ko) }, &plan, mapped,
                                            sizeof(mapped))),
              "kld copy_segments");

        mb_kld_dyn_info_t dyn = {};
        check(mb_is_ok(mb_kld_parse_dynamic((mb_span_t){ mapped, sizeof(mapped) }, &plan, &dyn)),
              "kld parse_dynamic");
        mb_kld_sym_info_t si = {};
        check(mb_kld_find_sym((mb_span_t){ mapped, sizeof(mapped) }, &dyn, "mb_module_desc", &si) &&
                  si.offset == 0x2000ULL && si.size == 64ULL,
              "kld find mb_module_desc");

        uint64_t load_base = 0xfffff00000100000ULL;
        char unres[32] = {};
        check(mb_is_ok(mb_kld_apply_relocs(mapped, sizeof(mapped), load_base, cases[c].mach, &dyn,
                                           test_kld_resolve_cb, nullptr, unres, sizeof(unres))),
              "kld apply_relocs");
        uint64_t v_rel = 0ULL, v_sym = 0ULL;
        memcpy(&v_rel, mapped + 0x2020U, sizeof(v_rel));
        memcpy(&v_sym, mapped + 0x2028U, sizeof(v_sym));
        check(v_rel == load_base + 0x1010ULL, "kld RELATIVE value");
        check(v_sym == 0xffffffff80201234ULL, "kld JUMP_SLOT value");

        mb_kld_image_plan_t pplan = {};
        check(mb_is_ok(mb_kld_parse_preloaded((mb_span_t){ ko, sizeof(ko) }, cases[c].mach,
                                              0x2100ULL, true, &pplan)),
              "kld parse_preloaded valid");
    }

    build_synthetic_ko(ko, sizeof(ko), MB_EM_X86_64, MB_R_X86_64_RELATIVE, MB_R_X86_64_JUMP_SLOT,
                       "no_such_sym", 1U);
    mb_kld_image_plan_t plan = {};
    mb_kld_dyn_info_t dyn = {};
    check(mb_is_ok(mb_kld_parse_elf((mb_span_t){ ko, sizeof(ko) }, MB_EM_X86_64, &plan)) &&
              mb_is_ok(mb_kld_copy_segments((mb_span_t){ ko, sizeof(ko) }, &plan, mapped,
                                            sizeof(mapped))) &&
              mb_is_ok(mb_kld_parse_dynamic((mb_span_t){ mapped, sizeof(mapped) }, &plan, &dyn)),
          "kld prep unresolved test");
    char unres[32] = {};
    check(mb_kld_apply_relocs(mapped, sizeof(mapped), 0xfffff00000200000ULL, MB_EM_X86_64, &dyn,
                              test_kld_resolve_cb, nullptr, unres, sizeof(unres))
                  .code == MB_ENOENT.code &&
              strcmp(unres, "no_such_sym") == 0,
          "kld unresolved global rejected");

    build_synthetic_ko(ko, sizeof(ko), MB_EM_X86_64, MB_R_X86_64_RELATIVE, MB_R_X86_64_JUMP_SLOT,
                       "weak_optional", 2U);
    check(mb_is_ok(mb_kld_parse_elf((mb_span_t){ ko, sizeof(ko) }, MB_EM_X86_64, &plan)) &&
              mb_is_ok(mb_kld_copy_segments((mb_span_t){ ko, sizeof(ko) }, &plan, mapped,
                                            sizeof(mapped))) &&
              mb_is_ok(mb_kld_parse_dynamic((mb_span_t){ mapped, sizeof(mapped) }, &plan, &dyn)) &&
              mb_is_ok(mb_kld_apply_relocs(mapped, sizeof(mapped), 0xfffff00000200000ULL,
                                           MB_EM_X86_64, &dyn, test_kld_resolve_cb, nullptr, unres,
                                           sizeof(unres))),
          "kld weak unresolved resolves to 0");

    wr32_le(ko + 64U + 56U + 4U, 7U);
    check(mb_kld_parse_elf((mb_span_t){ ko, sizeof(ko) }, MB_EM_X86_64, &plan).code ==
              MB_ENOEXEC.code,
          "kld W+X segment rejected");

    check(mb_kld_valid_name("mb_sample_drv") && !mb_kld_valid_name("") &&
              !mb_kld_valid_name("../evil"),
          "kld valid_name");
}

/* ---------------- Track G4: lib/panthor host tests ---------------- */

typedef struct {
    uint8_t ram[512U * 1024U];
    size_t next_off;
} pt_host_ram_t;

static bool pt_host_read_phys(void *MB_NULLABLE ctx, uint64_t pa, void *MB_NONNULL dst, size_t len) {
    const pt_host_ram_t *r = (const pt_host_ram_t *)ctx;
    if (r == nullptr || pa < 0x100000ULL) {
        return false;
    }
    uint64_t off = pa - 0x100000ULL;
    if (off + len > sizeof(r->ram)) {
        return false;
    }
    memcpy(dst, r->ram + off, len);
    return true;
}

static bool pt_host_write_phys(void *MB_NULLABLE ctx, uint64_t pa, const void *MB_NONNULL src,
                               size_t len) {
    pt_host_ram_t *r = (pt_host_ram_t *)ctx;
    if (r == nullptr || pa < 0x100000ULL) {
        return false;
    }
    uint64_t off = pa - 0x100000ULL;
    if (off + len > sizeof(r->ram)) {
        return false;
    }
    memcpy(r->ram + off, src, len);
    return true;
}

static bool pt_host_tbl_alloc(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa) {
    pt_host_ram_t *r = (pt_host_ram_t *)ctx;
    if (r == nullptr || r->next_off + 4096U > sizeof(r->ram)) {
        return false;
    }
    memset(r->ram + r->next_off, 0, 4096U);
    *out_pa = 0x100000ULL + (uint64_t)r->next_off;
    r->next_off += 4096U;
    return true;
}

static uint64_t pt_host_tbl_read(void *MB_NULLABLE ctx, uint64_t table_pa, size_t idx) {
    uint8_t b[8] = {};
    if (!pt_host_read_phys(ctx, table_pa + (uint64_t)idx * 8ULL, b, 8U)) {
        return 0ULL;
    }
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < 8U; i++) {
        v |= ((uint64_t)b[i]) << (8U * i);
    }
    return v;
}

static void pt_host_tbl_write(void *MB_NULLABLE ctx, uint64_t table_pa, size_t idx, uint64_t desc) {
    uint8_t b[8];
    for (size_t i = 0U; i < 8U; i++) {
        b[i] = (uint8_t)((desc >> (8U * i)) & 0xffU);
    }
    (void)pt_host_write_phys(ctx, table_pa + (uint64_t)idx * 8ULL, b, 8U);
}

static void pt_host_noop_delay(void *MB_NULLABLE ctx, uint32_t us) {
    (void)ctx;
    (void)us;
}

static uint32_t pt_host_sh_rd32(void *MB_NULLABLE ctx, size_t off) {
    const uint8_t *p = (const uint8_t *)ctx;
    return (uint32_t)p[off] | ((uint32_t)p[off + 1U] << 8) | ((uint32_t)p[off + 2U] << 16) |
           ((uint32_t)p[off + 3U] << 24);
}

static void pt_host_sh_wr32(void *MB_NULLABLE ctx, size_t off, uint32_t v) {
    uint8_t *p = (uint8_t *)ctx;
    p[off] = (uint8_t)(v & 0xffU);
    p[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    p[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    p[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}

static void test_panthor(void) {
    /* 1. Probe, Sky1 harvesting, coherency, SYSC_ALLOC, S5 reset bit map */
    pt_host_ram_t *ram = (pt_host_ram_t *)calloc(1U, sizeof(pt_host_ram_t));
    check(ram != nullptr, "panthor host ram alloc");
    mb_panthor_sim_t sim;
    mb_panthor_sim_init(&sim, (mb_panthor_phys_ops_t){
                                  .ctx = ram,
                                  .read_phys = pt_host_read_phys,
                                  .write_phys = pt_host_write_phys,
                              });
    mb_panthor_regs_t regs = mb_panthor_sim_regs(&sim);
    mb_panthor_delay_t dly = { .ctx = nullptr, .delay_us = pt_host_noop_delay };

    mb_panthor_info_t info = {};
    check(mb_is_ok(mb_panthor_probe(&regs, &info)), "panthor probe Sky1");
    check(info.gpu_id == 0xc8700008U && strcmp(mb_panthor_product_name(&info), "Mali-G720-Immortalis") == 0,
          "panthor Mali-G720-Immortalis identity");
    check(mb_pt_info_va_bits(&info) == 48U && mb_pt_info_pa_bits(&info) == 40U,
          "panthor 48b VA / 40b PA");
    check(mb_panthor_sky1_harvested(info.shader_present, 0x0000000fU) == 0x00550555ULL,
          "panthor Sky1 no fuses harvested");
    check(mb_panthor_sky1_harvested(info.shader_present, 0x0000001fU) == 0x00550554ULL,
          "panthor Sky1 core 0 fused off");
    check(mb_panthor_sky1_coherency(&info) == MB_PT_COHERENCY_SHAREABLE_CACHE,
          "panthor Sky1 ACE-Lite + shareable cache");
    uint8_t ids[2] = { 0U, 5U };
    uint8_t pols[2] = { 0x22U, 0x33U };
    uint32_t sysc_w[8] = {};
    check(mb_panthor_sky1_sysc_from_pairs(ids, pols, 2U, sysc_w) && sysc_w[0] == 0x22U &&
              sysc_w[1] == 0x3300U,
          "panthor Sky1 sysc_from_pairs");
    uint32_t roff = 0U, rbit = 0U;
    check(mb_panthor_sky1_s5_reset_bit(MB_PT_SKY1_RST_GPU, &roff, &rbit) && roff == 0x400U &&
              rbit == 6U,
          "panthor Sky1 S5 reset line 9 = 0x400 bit 6");
    check(mb_panthor_sky1_s5_reset_bit(MB_PT_SKY1_RST_GPU_RCSU, &roff, &rbit) && roff == 0x800U &&
              rbit == 28U,
          "panthor Sky1 S5 RCSU reset line 119 = 0x800 bit 28");

    /* 2. Soft reset, SYSC, L2 power up/down, cache flush */
    mb_panthor_sky1_program_sysc(&regs);
    check(sim.sysc_pbha3 == MB_PT_SKY1_PBHA_OVERRIDE3 && sim.sysc_alloc[0] == 0x00230000U,
          "panthor SYSC programmed");
    check(mb_is_ok(mb_panthor_soft_reset(&regs, &dly)), "panthor soft reset");
    check(mb_is_ok(mb_panthor_l2_power_up(&regs, &dly, mb_panthor_sky1_coherency(&info))),
          "panthor L2 power up");
    check(mb_is_ok(mb_panthor_flush(&regs, &dly, MB_PT_FLUSH_PAGE_TABLES)),
          "panthor cache flush");
    check(mb_is_ok(mb_panthor_l2_power_down(&regs, &dly)), "panthor L2 power down");
    sim.dead = true;
    check(mb_panthor_soft_reset(&regs, &dly).code == MB_ETIMEDOUT.code, "panthor dead GPU timeout");
    sim.dead = false;

    /* 3. Firmware path, synth builder & parser */
    char fwp[64];
    (void)mb_panthor_fw_path(12U, 8U, fwp, sizeof(fwp));
    check(strcmp(fwp, "arm/mali/arch12.8/mali_csffw.bin") == 0, "panthor fw path");
    uint8_t fw_blob[512];
    size_t fw_len = mb_panthor_fw_build_synth(fw_blob, sizeof(fw_blob));
    mb_panthor_fw_image_t fw_img = {};
    check(fw_len > 0U && mb_is_ok(mb_panthor_fw_parse(fw_blob, fw_len, &fw_img)),
          "panthor synth fw parse");
    check(fw_img.count == 2U && fw_img.skipped_protected == 1U && fw_img.has_git_sha &&
              fw_img.sections[fw_img.shared_idx].va_start == MB_PT_FW_SHARED_VA,
          "panthor synth fw sections + skipped protected + git_sha");
    fw_blob[0] ^= 0xffU;
    check(mb_is_err(mb_panthor_fw_parse(fw_blob, fw_len, &fw_img)), "panthor bad magic refused");

    /* 4. 4-level LPAE MMU map/walk/unmap + lockaddr + full simulated MCU boot & job execution */
    mb_panthor_tables_t tbl = {
        .ctx = ram,
        .alloc_table = pt_host_tbl_alloc,
        .read_desc = pt_host_tbl_read,
        .write_desc = pt_host_tbl_write,
    };
    uint64_t mcu_root = 0ULL;
    check(pt_host_tbl_alloc(ram, &mcu_root), "panthor alloc mcu root");
    size_t sh_off = ram->next_off;
    uint64_t sh_pa = 0x100000ULL + (uint64_t)sh_off;
    ram->next_off += 0x20000U; /* 128 KiB shared section */
    check(mb_is_ok(mb_panthor_mmu_map(&tbl, mcu_root, 48U, MB_PT_FW_SHARED_VA, sh_pa, 0x20000ULL,
                                      (mb_panthor_map_t){ .no_exec = true })),
          "panthor map MCU shared VA");
    uint64_t desc = mb_panthor_mmu_walk(&tbl, mcu_root, 48U, MB_PT_FW_SHARED_VA);
    check((desc & 0x0000fffffffff000ULL) == sh_pa, "panthor LPAE walk matches PA");
    check(mb_panthor_mmu_lockaddr(0x1000000ULL, 0x1001000ULL) == (0x1000000ULL | 14ULL),
          "panthor lockaddr min 32 KiB window");

    /* Boot simulated MCU, discover v3.13.0 CSF interface, configure, ping, and halt */
    check(mb_is_ok(mb_panthor_l2_power_up(&regs, &dly, mb_panthor_sky1_coherency(&info))),
          "panthor L2 up for sim");
    check(mb_is_ok(mb_panthor_mmu_enable(&regs, &dly, 0U, mcu_root, mb_panthor_mmu_memattr(false),
                                         mb_panthor_mmu_transcfg(48U, false))),
          "panthor enable AS0");
    mb_pt_write32(&regs, MB_PT_REG_MCU_CONTROL, MB_PT_MCU_CTRL_AUTO);
    check((mb_pt_read32(&regs, MB_PT_REG_JOB_INT + MB_PT_INT_RAWSTAT) & MB_PT_JOB_INT_GLOBAL) != 0U,
          "panthor sim MCU boot signal");

    mb_panthor_shared_t sh = {
        .ctx = ram->ram + sh_off,
        .len = 0x20000U,
        .read32 = pt_host_sh_rd32,
        .write32 = pt_host_sh_wr32,
    };
    mb_panthor_csf_iface_t iface = {};
    check(mb_is_ok(mb_panthor_csf_discover(&sh, &iface)) && iface.version.major == 3U &&
              iface.version.minor == 13U && iface.groups == 8U && iface.streams == 8U &&
              mb_pt_csf_work_regs(&iface) == 128U,
          "panthor CSF v3.13.0 discover");
    mb_panthor_csf_configure(&sh, &iface, info.shader_present, 900000000ULL);
    mb_pt_write32(&regs, MB_PT_DOORBELL_BASE, 1U);
    check(mb_panthor_csf_acked(&sh, &iface, MB_PT_GLB_CONFIG_BITS), "panthor CSF config ack");
    mb_panthor_csf_ping(&sh, &iface);
    mb_pt_write32(&regs, MB_PT_DOORBELL_BASE, 1U);
    check(mb_panthor_csf_acked(&sh, &iface, MB_PT_GLB_REQ_PING), "panthor CSF ping ack");
    mb_panthor_csf_request_halt(&sh, &iface);
    mb_pt_write32(&regs, MB_PT_DOORBELL_BASE, 1U);
    check(mb_panthor_csf_halted(&sh, &iface, mb_pt_read32(&regs, MB_PT_REG_MCU_STATUS)),
          "panthor CSF halt ack");

    /* 5. Ring instruction builder */
    uint64_t job_w[MB_PT_RING_JOB_WORDS] = {};
    mb_panthor_ring_build_job(128U, 8U, 0x1000000ULL, 24U, 0x2000000ULL, 1U, job_w);
    check((job_w[0] >> 56) == 0x02ULL && (job_w[5] >> 56) == 0x20ULL &&
              (job_w[9] >> 56) == 0x33ULL && (job_w[10] >> 56) == 0x2fULL,
          "panthor ring 16-word job encoding");

    /* 6. Turn scheduler (fairness + 100 ms starvation boost + realtime immunity + AS limit) */
    mb_panthor_plan_entry_t ents[9] = {};
    for (size_t i = 0U; i < 8U; i++) {
        ents[i] = (mb_panthor_plan_entry_t){
            .user = 1U, .has_csg = true, .csg = (uint8_t)(15U - i), .space_vm = (uint32_t)(i + 1U),
            .busy = true, .ran = MB_PT_STARVED_NS,
        };
    }
    ents[8] = (mb_panthor_plan_entry_t){
        .user = 0U, .has_csg = false, .space_vm = 99U, .busy = true, .ran = 0ULL,
    };
    mb_panthor_plan_out_t pl = {};
    mb_panthor_plan(ents, 9U, (mb_panthor_plan_room_t){ .slots = 8U, .spaces = 7U }, MB_PT_STARVED_NS,
                    true, true, &pl);
    check(pl.ahead && pl.count == 7U && pl.order[0] == 8U,
          "panthor plan boosts starved low-priority group & respects 7 AS limit");

    /* 7. Watchdog & 4-at-once held_back */
    mb_panthor_rank_t rks[6] = {
        { 1U, 7U }, { 1U, 6U }, { 1U, 5U }, { 1U, 4U }, { 1U, 3U }, { 0U, 2U },
    };
    check(!mb_panthor_held_back(rks[0], rks, 6U) && !mb_panthor_held_back(rks[3], rks, 6U) &&
              mb_panthor_held_back(rks[4], rks, 6U) && mb_panthor_held_back(rks[5], rks, 6U),
          "panthor 4-at-once held_back");
    mb_panthor_watch_t w = {};
    check(mb_panthor_watch_look(&w, 0U, 0U, true, 100ULL, nullptr) == MB_PANTHOR_LOOK_IDLE,
          "panthor watch idle");
    check(mb_panthor_watch_look(&w, 0U, 1U, true, 100ULL, nullptr) == MB_PANTHOR_LOOK_UNTIL,
          "panthor watch running");
    check(mb_panthor_watch_look(&w, 0U, 1U, false, 100ULL + 10ULL * MB_PT_LIMIT_NS, nullptr) ==
              MB_PANTHOR_LOOK_UNTIL,
          "panthor watch held_back time does not count");
    check(mb_panthor_watch_look(&w, 0U, 1U, true, 100ULL + 11ULL * MB_PT_LIMIT_NS, nullptr) ==
              MB_PANTHOR_LOOK_OVERDUE,
          "panthor watch overdue after 5s runnable");

    free(ram);
}

typedef struct {
    uint64_t tables[32][1024];
    size_t count;
} rad_test_pt_t;

static bool rad_t_pt_alloc(void *ctx, size_t bytes, uint64_t *out_addr) {
    rad_test_pt_t *p = (rad_test_pt_t *)ctx;
    if (p->count >= 32U || bytes > sizeof(p->tables[0])) {
        return false;
    }
    size_t idx = p->count++;
    memset(p->tables[idx], 0, sizeof(p->tables[idx]));
    *out_addr = ((uint64_t)(idx + 1U)) << 20;
    return true;
}

static uint64_t rad_t_pt_read(void *ctx, uint64_t addr, size_t idx) {
    const rad_test_pt_t *p = (const rad_test_pt_t *)ctx;
    size_t t = (size_t)(addr >> 20);
    if (t == 0U || t > p->count || idx >= 1024U) {
        return 0ULL;
    }
    return p->tables[t - 1U][idx];
}

static void rad_t_pt_write(void *ctx, uint64_t addr, size_t idx, uint64_t d) {
    rad_test_pt_t *p = (rad_test_pt_t *)ctx;
    size_t t = (size_t)(addr >> 20);
    if (t == 0U || t > p->count || idx >= 1024U) {
        return;
    }
    p->tables[t - 1U][idx] = d;
}

typedef struct {
    uint8_t mem[8192];
} rad_t_mem_t;

static bool rad_t_read_mem(void *ctx, uint64_t addr, bool is_sys, void *dst, size_t len) {
    (void)is_sys;
    rad_t_mem_t *m = (rad_t_mem_t *)ctx;
    if (addr + len > sizeof(m->mem)) {
        return false;
    }
    memcpy(dst, m->mem + addr, len);
    return true;
}

static bool rad_t_write_mem(void *ctx, uint64_t addr, bool is_sys, const void *src, size_t len) {
    (void)is_sys;
    rad_t_mem_t *m = (rad_t_mem_t *)ctx;
    if (addr + len > sizeof(m->mem)) {
        return false;
    }
    memcpy(m->mem + addr, src, len);
    return true;
}

static void test_radeon(void) {
    /* 1. PCI matching & amdgpu 3.64 UAPI encoders */
    enum mb_radeon_part part = MB_RAD_PART_RAPHAEL;
    check(mb_radeon_match_pci(0x1002U, 0x164eU, &part) && part == MB_RAD_PART_RAPHAEL,
          "radeon match Raphael");
    check(mb_radeon_match_pci(0x1002U, 0x73dfU, &part) && part == MB_RAD_PART_NAVI22,
          "radeon match Navi 22");
    check(mb_radeon_match_pci(0x1002U, 0x6798U, &part) && part == MB_RAD_PART_TAHITI,
          "radeon match Tahiti XT");
    check(!mb_radeon_match_pci(0x8086U, 0x164eU, nullptr), "radeon reject non-AMD");

    mb_radeon_device_info_t dinfo = {};
    mb_radeon_default_device_info(MB_RAD_PART_TAHITI, &dinfo);
    uint8_t dbytes[MB_RAD_DEVICE_INFO_SIZE] = {};
    mb_radeon_encode_device_info(&dinfo, dbytes);
    check(dbytes[0] == 0x98U && dbytes[1] == 0x67U && dinfo.family == 110U &&
              dinfo.cu_active_number == 32U && dinfo.pte_fragment_size == (8U << 20),
          "radeon Tahiti DeviceInfo encoding");

    uint32_t kept_val = 0U;
    check(mb_radeon_mmr_allowed(MB_RAD_PART_RAPHAEL, 0x263eU, &kept_val) && kept_val == 0x42U &&
              !mb_radeon_mmr_allowed(MB_RAD_PART_RAPHAEL, 0xdeadU, nullptr),
          "radeon MMR allow-list");

    /* 2. IP Discovery table build + parse + checksum rejection */
    uint8_t disc_raw[512] = {};
    size_t dlen = mb_radeon_discovery_build_synth(MB_RAD_PART_RAPHAEL, disc_raw, sizeof(disc_raw));
    mb_radeon_discovery_t disc = {};
    check(dlen > 0U && mb_is_ok(mb_radeon_discovery_parse(disc_raw, dlen, &disc)) &&
              disc.ip_count == 7U && disc.gc.present && disc.gc.shader_engines == 1U,
          "radeon IP discovery parse");
    const mb_radeon_ip_block_t *gc = mb_radeon_discovery_find(&disc, MB_RAD_HW_GC, 0U);
    check(gc != nullptr && gc->major == 10U && gc->minor == 3U && gc->revision == 6U,
          "radeon IP discovery GC 10.3.6");
    disc_raw[0x50] ^= 0x01U; /* corrupt IP table byte */
    check(mb_is_err(mb_radeon_discovery_parse(disc_raw, dlen, &disc)),
          "radeon IP discovery checksum rejects corruption");

    /* 3. VFCT two-pass bus match (Mac Pro dual D700s at bus 2 and bus 6) + AtomBIOS */
    uint8_t rom[512] = {};
    size_t rlen = mb_radeon_vbios_build_synth(MB_RAD_PART_TAHITI, rom, sizeof(rom));
    mb_radeon_vbios_t vb = {};
    check(rlen > 0U && mb_is_ok(mb_radeon_vbios_parse(rom, rlen, &vb)) && vb.has_boot_clocks &&
              vb.boot_engine_10khz == 45000U && vb.boot_memory_10khz == 15000U,
          "radeon AtomBIOS parse");
    check(mb_radeon_vbios_patch_mem_module(rom, rlen, 2U) && rom[0x158U] == 2U,
          "radeon VBIOS BIOS_SCRATCH_4 memory module patch");

    uint8_t vfct[1200] = {};
    uint32_t vlen = 0x38U + 2U * (28U + (uint32_t)rlen);
    vfct[4] = (uint8_t)(vlen & 0xffU);
    vfct[5] = (uint8_t)((vlen >> 8) & 0xffU);
    vfct[0x34] = 0x38U;
    /* Block 0: bus 2, dev 0, func 0, 1002:6798 */
    size_t b0 = 0x38U;
    vfct[b0 + 0] = 2U;
    vfct[b0 + 0x0c] = 0x02U;
    vfct[b0 + 0x0d] = 0x10U;
    vfct[b0 + 0x0e] = 0x98U;
    vfct[b0 + 0x0f] = 0x67U;
    vfct[b0 + 0x18] = (uint8_t)(rlen & 0xffU);
    vfct[b0 + 0x19] = (uint8_t)((rlen >> 8) & 0xffU);
    memcpy(vfct + b0 + 28U, rom, rlen);
    /* Block 1: bus 6, dev 0, func 0, 1002:6798 */
    size_t b1 = b0 + 28U + rlen;
    vfct[b1 + 0] = 6U;
    vfct[b1 + 0x0c] = 0x02U;
    vfct[b1 + 0x0d] = 0x10U;
    vfct[b1 + 0x0e] = 0x98U;
    vfct[b1 + 0x0f] = 0x67U;
    vfct[b1 + 0x18] = (uint8_t)(rlen & 0xffU);
    vfct[b1 + 0x19] = (uint8_t)((rlen >> 8) & 0xffU);
    memcpy(vfct + b1 + 28U, rom, rlen);
    mb_radeon_vfct_match_t vm = {};
    check(mb_is_ok(mb_radeon_vfct_find(vfct, vlen, (mb_radeon_pci_bdf_t){ 0x1002U, 0x6798U, 6U, 0U, 0U }, &vm)) &&
              vm.exact_bus_match && vm.image_off == b1 + 28U,
          "radeon VFCT exact bus 6 match for Mac Pro dual D700");

    /* 4. RDNA2 4-level GPUVM (4 KiB + 2 MiB PDE_IS_PTE) & SI 2-level GPUVM */
    rad_test_pt_t *pt = (rad_test_pt_t *)calloc(1U, sizeof(rad_test_pt_t));
    check(pt != nullptr, "alloc rad_test_pt_t");
    mb_radeon_tables_t tbl = {
        .ctx = pt,
        .alloc_table = rad_t_pt_alloc,
        .read_desc = rad_t_pt_read,
        .write_desc = rad_t_pt_write,
    };
    uint64_t root4 = 0ULL;
    check(rad_t_pt_alloc(pt, 4096U, &root4), "vm4 root");
    uint64_t p512[512];
    for (size_t i = 0U; i < 512U; i++) {
        p512[i] = 0x200000ULL + (uint64_t)i * 4096ULL;
    }
    mb_radeon_vm_flags_t vf = { .readable = true, .writeable = true, .executable = true, .system = false };
    check(mb_is_ok(mb_radeon_vm4_map_pages(&tbl, root4, 0x400000ULL, p512, 512U, vf, true, true)),
          "vm4 2 MiB PDE_IS_PTE map");
    uint64_t out_pa = 0ULL, out_pte = 0ULL;
    check(mb_radeon_vm4_walk(&tbl, root4, 0x401234ULL, &out_pa, &out_pte) &&
              out_pa == 0x201234ULL && (out_pte & MB_RAD_PDE_IS_PTE) != 0ULL,
          "vm4 2 MiB PDE_IS_PTE walk");
    check(mb_is_ok(mb_radeon_vm4_unmap(&tbl, root4, 0x400000ULL, 2ULL << 20)) &&
              !mb_radeon_vm4_walk(&tbl, root4, 0x401234ULL, &out_pa, nullptr),
          "vm4 2 MiB unmap");

    pt->count = 0U;
    uint64_t root2 = 0ULL;
    check(rad_t_pt_alloc(pt, 8192U, &root2), "vm2 root");
    uint64_t p2[2] = { 0x0ULL, 0x1000ULL };
    mb_radeon_vm_flags_t sf = { .readable = true, .writeable = true, .system = true, .snooped = true };
    check(mb_is_ok(mb_radeon_vm2_map_pages(&tbl, root2, 0x100000ULL, p2, 2U, sf)), "vm2 map");
    check(mb_radeon_vm2_walk(&tbl, root2, 0x101040ULL, &out_pa, &out_pte) &&
              out_pa == 0x1040ULL && (out_pte & MB_RAD_PTE_SYSTEM) != 0ULL,
          "vm2 walk");

    /* 5. Near/Far VRAM coalescing allocator */
    mb_radeon_vram_t vram = {};
    mb_radeon_vram_init(&vram, 64ULL << 20, 200ULL << 20, 256ULL << 20, 6144ULL << 20);
    mb_radeon_vram_alloc_t a1 = {}, a2 = {}, a3 = {};
    check(mb_radeon_vram_take(&vram, 1ULL << 20, 4096ULL, MB_RAD_REACH_NEVER, &a1) && a1.is_far,
          "vram Reach::Never goes far");
    check(mb_radeon_vram_take(&vram, 1ULL << 20, 4096ULL, MB_RAD_REACH_NEEDED, &a2) && !a2.is_far,
          "vram Reach::Needed goes near");
    check(mb_radeon_vram_take(&vram, 16ULL << 20, 4096ULL, MB_RAD_REACH_UNSAID_MOVABLE, &a3) &&
              a3.is_far,
          "vram large movable goes far");
    mb_radeon_vram_give(&vram, &a1);
    mb_radeon_vram_give(&vram, &a2);
    mb_radeon_vram_give(&vram, &a3);
    check(vram.near_pool.used_bytes == 0ULL && vram.far_pool.used_bytes == 0ULL &&
              vram.far_pool.run_count == 1U,
          "vram free coalesces cleanly");

    /* 6. IH 5.2.1 codec & SI PowerPlay DPM policy (Mac Pro D700 thermal hysteresis + plimit) */
    mb_radeon_ih_entry_t ih_in = { .client_id = 0x14U, .src_id = 181U, .vmid = 3U, .timestamp = 0x123456789ULL };
    uint32_t ih_raw[8] = {};
    mb_radeon_ih_entry_t ih_out = {};
    mb_radeon_ih_encode(&ih_in, ih_raw);
    mb_radeon_ih_decode(ih_raw, &ih_out);
    check(ih_out.client_id == 0x14U && ih_out.src_id == 181U && ih_out.vmid == 3U &&
              ih_out.timestamp == 0x123456789ULL,
          "radeon IH 5.2.1 round-trip");

    mb_radeon_si_pp_t pp = {};
    mb_radeon_si_d700_default_pp(&pp);
    mb_radeon_si_plan_t plan = {};
    mb_radeon_si_env_t env = {
        .displays_known = true, .display_count = 1U, .blank_us = 461U, .dispclk_10khz = 0U,
        .platform_limit = false, .temp_mc = 60000, .prev_gpu_too_hot = false,
    };
    check(mb_is_ok(mb_radeon_si_dpm_plan(&pp, &env, &plan)) && !plan.low_only &&
              !plan.mem_switching_off && plan.levels[plan.level_count - 1U].engine_10khz == 85000U,
          "radeon SI DPM cool perf 850 MHz");
    env.platform_limit = true;
    check(mb_is_ok(mb_radeon_si_dpm_plan(&pp, &env, &plan)) && plan.low_only &&
              plan.levels[0].engine_10khz == 30000U,
          "radeon SI DPM Mac Pro plimit clamps to 300 MHz battery state");
    env.platform_limit = false;
    env.temp_mc = 121000;
    check(mb_is_ok(mb_radeon_si_dpm_plan(&pp, &env, &plan)) && plan.gpu_too_hot && plan.low_only,
          "radeon SI DPM 121C trips hot");
    env.temp_mc = 95000;
    env.prev_gpu_too_hot = true;
    check(mb_is_ok(mb_radeon_si_dpm_plan(&pp, &env, &plan)) && plan.gpu_too_hot && plan.low_only,
          "radeon SI DPM 95C stays hot under 90C hysteresis");
    env.temp_mc = 85000;
    env.blank_us = 300U;
    check(mb_is_ok(mb_radeon_si_dpm_plan(&pp, &env, &plan)) && !plan.gpu_too_hot &&
              plan.mem_switching_off,
          "radeon SI DPM 85C cools and <450us blank disables mem clock switch");

    /* 7. Simulator IB execution (PM4 WRITE_DATA + SDMA5 WRITE/COPY + WAIT_REG_MEM stall) */
    rad_t_mem_t *tmem = (rad_t_mem_t *)calloc(1U, sizeof(rad_t_mem_t));
    check(tmem != nullptr, "alloc rad_t_mem_t");
    mb_radeon_sim_t sim = {};
    mb_radeon_sim_init(&sim, MB_RAD_PART_TAHITI,
                       (mb_radeon_sim_mem_t){ .ctx = tmem, .read_mem = rad_t_read_mem, .write_mem = rad_t_write_mem },
                       tbl);
    uint32_t ib_w[16] = {};
    size_t nw = mb_radeon_pm4_write_data32(ib_w, 16U, false, 0x101000ULL, 0x600dcafeU);
    memcpy(tmem->mem + 0U, ib_w, nw * 4U);
    check(mb_radeon_sim_exec_ib(&sim, root2, MB_AMDGPU_IP_GFX, 0x100000ULL, (uint32_t)(nw * 4U), 64U, nullptr) ==
              MB_RAD_EXEC_DONE,
          "radeon sim PM4 WRITE_DATA");
    uint32_t got = 0U;
    memcpy(&got, tmem->mem + 0x1000U, 4U);
    check(got == 0x600dcafeU, "radeon sim wrote 0x600dcafe through real 2-level page tables");

    nw = mb_radeon_pm4_wait_mem_eq(ib_w, 16U, false, 0x101010ULL, 0xdeadbeefU, 0xffffffffU, 16U);
    memcpy(tmem->mem + 0U, ib_w, nw * 4U);
    check(mb_radeon_sim_exec_ib(&sim, root2, MB_AMDGPU_IP_GFX, 0x100000ULL, (uint32_t)(nw * 4U), 64U, nullptr) ==
              MB_RAD_EXEC_STALLED,
          "radeon sim WAIT_REG_MEM detects hung IB");

    free(tmem);
    free(pt);
}

static bool i915_t_ggtt_read(void *MB_NULLABLE ctx, uint32_t idx, uint64_t *MB_NONNULL out) {
    const uint64_t *base = (const uint64_t *)ctx;
    if (base == nullptr) {
        return false;
    }
    return mb_i915_ggtt_entry(*base + (uint64_t)idx * MB_I915_PAGE, out);
}

typedef struct {
    uint64_t tables[16][512];
    size_t count;
    size_t limit;
} i915_t_pt_t;

static mb_errno_t i915_t_pt_alloc(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa) {
    i915_t_pt_t *p = (i915_t_pt_t *)ctx;
    if (p == nullptr || p->count >= p->limit || p->count >= 16U) {
        return MB_ENOMEM;
    }
    size_t idx = p->count++;
    memset(p->tables[idx], 0, sizeof(p->tables[idx]));
    *out_pa = ((uint64_t)(idx + 1U)) * MB_I915_PAGE;
    return MB_OK;
}

static uint64_t i915_t_pt_read(void *MB_NULLABLE ctx, uint64_t pa, uint32_t idx) {
    const i915_t_pt_t *p = (const i915_t_pt_t *)ctx;
    size_t t = (size_t)(pa / MB_I915_PAGE);
    if (p == nullptr || t == 0U || t > p->count || idx >= 512U) {
        return 0ULL;
    }
    return p->tables[t - 1U][idx];
}

static void i915_t_pt_write(void *MB_NULLABLE ctx, uint64_t pa, uint32_t idx, uint64_t v) {
    i915_t_pt_t *p = (i915_t_pt_t *)ctx;
    size_t t = (size_t)(pa / MB_I915_PAGE);
    if (p == nullptr || t == 0U || t > p->count || idx >= 512U) {
        return;
    }
    p->tables[t - 1U][idx] = v;
}

static void test_i915(void) {
    /* 1. PCI matching & engine helpers */
    enum mb_i915_chip chip = MB_I915_CHIP_KBL_S_GT2;
    check(mb_i915_match_pci(0x8086U, 0x3e91U, &chip) && chip == MB_I915_CHIP_CFL_S_GT2,
          "i915 match OptiPlex 3060 8086:3e91");
    check(mb_i915_match_pci(0x8086U, 0x5912U, &chip) && chip == MB_I915_CHIP_KBL_S_GT2,
          "i915 match KBL-S GT2 8086:5912");
    check(!mb_i915_match_pci(0x1002U, 0x3e91U, nullptr), "i915 reject non-Intel vendor");
    check(mb_i915_engine_mmio_base(MB_I915_ENG_RENDER) == 0x2000U &&
              mb_i915_engine_mmio_base(MB_I915_ENG_COPY) == 0x22000U &&
              mb_i915_engine_lrc_pages(MB_I915_ENG_RENDER) == 22U,
          "i915 engine MMIO bases & LRC pages");

    /* 2. GGTT GMCH_CTRL, stolen handover, and run-length compression */
    check(mb_i915_ggtt_entries(0x01c1U) == (1U << 20), "i915 OptiPlex 1M GGTT entries");
    check(mb_i915_ggtt_stolen_bytes(0x01c1U) == (32ULL << 20), "i915 OptiPlex 32 MiB stolen");
    check(mb_i915_ggtt_stolen_bytes(0xf000U) == (4ULL << 20), "i915 4 MiB stolen encoding");
    uint64_t stolen_base = 0xbd800000ULL;
    mb_i915_fw_plane_t fwp = { .surface_offset = 0U, .pitch = 7680U, .height = 1080U };
    mb_i915_ggtt_handover_t ho = {};
    check(mb_is_ok(mb_i915_ggtt_handover(&fwp, 1U, stolen_base, stolen_base + (32ULL << 20),
                                         i915_t_ggtt_read, &stolen_base, &ho)),
          "i915 GGTT handover 1920x1080");
    check(ho.keep_start == 0U && ho.keep_end == 2025U &&
              ho.scratch_pa == stolen_base + 2025ULL * MB_I915_PAGE,
          "i915 GGTT handover keeps 2025 pages + scratch immediately after");
    uint64_t ggtt_s[9] = { 0x5001ULL, 0x6001ULL, 0x7001ULL, 0x9001ULL, 0x9001ULL,
                           0x9001ULL, 0ULL,      0ULL,      0x1001ULL };
    mb_i915_ggtt_run_t runs[8] = {};
    bool all_runs = false;
    size_t nr = mb_i915_ggtt_runs(ggtt_s, 9U, runs, 8U, &all_runs);
    check(all_runs && nr == 4U && runs[0].target == MB_I915_GGTT_RANGE && runs[0].count == 3U &&
              runs[1].target == MB_I915_GGTT_PAGE && runs[1].count == 3U &&
              runs[2].target == MB_I915_GGTT_INVALID && runs[2].count == 2U,
          "i915 GGTT run-length compression");

    /* 3. 4-level 48-bit PPGTT: nowhere, map, unmap, all-or-nothing OOM rollback */
    i915_t_pt_t *pt = (i915_t_pt_t *)calloc(1U, sizeof(i915_t_pt_t));
    check(pt != nullptr, "i915 pt alloc");
    pt->limit = 16U;
    mb_i915_tbl_ops_t ops = {
        .ctx = pt,
        .alloc_table = i915_t_pt_alloc,
        .read_entry = i915_t_pt_read,
        .write_entry = i915_t_pt_write,
    };
    mb_i915_nowhere_t nowh = {};
    uint64_t root = 0ULL;
    check(mb_is_ok(mb_i915_ppgtt_init_nowhere(&ops, 0x77777000ULL, &nowh)), "i915 ppgtt nowhere");
    check(mb_is_ok(mb_i915_ppgtt_create(&ops, &nowh, &root)), "i915 ppgtt root");
    uint64_t zero_pte = 0x77777000ULL | MB_I915_PTE_PRESENT | MB_I915_PTE_CACHED;
    check(mb_i915_ppgtt_walk(&ops, root, 0ULL) == zero_pte, "i915 unmapped walks to RO zeroes");
    uint64_t high_va = 0x7f123fffe000ULL;
    uint64_t pas[5] = { 0x100000000ULL, 0x100003000ULL, 0x100006000ULL, 0x100009000ULL,
                        0x10000c000ULL };
    mb_i915_ppgtt_access_t rw_c = { .writable = true, .cached = true };
    check(mb_is_ok(mb_i915_ppgtt_map(&ops, &nowh, root, high_va, pas, 5U, rw_c)),
          "i915 ppgtt map across two leaf tables");
    check(mb_i915_ppgtt_walk(&ops, root, high_va) == (pas[0] | 0x83ULL) &&
              mb_i915_ppgtt_walk(&ops, root, high_va + 4ULL * MB_I915_PAGE) == (pas[4] | 0x83ULL),
          "i915 ppgtt walk high 48-bit VA");
    mb_i915_ppgtt_unmap(&ops, &nowh, root, high_va + MB_I915_PAGE, 3U);
    check(mb_i915_ppgtt_walk(&ops, root, high_va + MB_I915_PAGE) == zero_pte &&
              mb_i915_ppgtt_walk(&ops, root, high_va + 4ULL * MB_I915_PAGE) == (pas[4] | 0x83ULL),
          "i915 ppgtt partial unmap restores zeroes");
    /* OOM rollback across boundary */
    pt->limit = pt->count + 3U; /* enough for first table (3 levels) but not second leaf */
    uint64_t two_pas[2] = { 0x1000ULL, 0x2000ULL };
    check(mb_is_err(mb_i915_ppgtt_map(&ops, &nowh, root, 511ULL * MB_I915_PAGE, two_pas, 2U, rw_c)),
          "i915 ppgtt OOM returns error");
    check(mb_i915_ppgtt_walk(&ops, root, 511ULL * MB_I915_PAGE) == zero_pte,
          "i915 ppgtt OOM rolls back first mapped page");
    free(pt);

    /* 4. OpRegion & VBT v212 (OptiPlex 3060) */
    uint8_t *opreg = (uint8_t *)calloc(1U, MB_I915_OPREGION_LEN);
    check(opreg != nullptr && mb_i915_vbt_build_optiplex(opreg, MB_I915_OPREGION_LEN) == MB_I915_OPREGION_LEN,
          "i915 build OptiPlex OpRegion");
    mb_i915_vbt_t vbt = {};
    check(mb_is_ok(mb_i915_vbt_from_opregion(opreg, MB_I915_OPREGION_LEN, &vbt)),
          "i915 parse OptiPlex VBT");
    check(vbt.version == 212U && vbt.output_count == 4U && vbt.outputs[1].port == MB_I915_PORT_B &&
              vbt.outputs[1].hdmi && !vbt.outputs[1].display_port && vbt.outputs[1].ddc_pin == 1U &&
              vbt.outputs[3].port == MB_I915_PORT_D && vbt.outputs[3].ddc_pin == 4U &&
              vbt.outputs[3].hdmi_boost == 7U,
          "i915 VBT OptiPlex ports + CNP pin 3->4 + port D boost");
    free(opreg);

    /* 5. CDCLK, HDMI WRPLL (148.5 MHz exact bitmatch), Watermarks & Audio */
    check(mb_i915_cdclk_most(false, 0U) == 675000U &&
              mb_i915_cdclk_enough(false, 148500U) == 337500U &&
              mb_i915_cdclk_enough(false, 594000U) == 675000U,
          "i915 CDCLK choices");
    mb_i915_wrpll_t pll = {};
    check(mb_i915_wrpll_hdmi(148500U, &pll) && pll.cfgcr1 == 0x80400173U &&
              pll.cfgcr2 == 0x000003a5U,
          "i915 HDMI WRPLL 148.5 MHz exact firmware bitmatch (0x80400173 / 0x000003a5)");
    uint64_t made = mb_i915_wrpll_freq_hz(pll);
    check(made >= 148498000ULL && made <= 148502000ULL, "i915 HDMI WRPLL decoded freq ~148.5 MHz");
    check(!mb_i915_wrpll_hdmi(0U, &pll) && !mb_i915_wrpll_hdmi(1000000U, &pll),
          "i915 HDMI WRPLL rejects out-of-range clocks");
    uint32_t widths[3] = { 1920U, 0U, 1920U };
    uint32_t ddb_s[3] = {}, ddb_e[3] = {};
    mb_i915_ddb_split(widths, 3U, ddb_s, ddb_e);
    check(ddb_s[0] == 0U && ddb_e[0] == 446U && ddb_s[1] == 0U && ddb_e[1] == 0U &&
              ddb_s[2] == 446U && ddb_e[2] == 892U,
          "i915 DDB 892-block split across dual 1080p pipes");
    mb_i915_wm_timing_t t1080 = { .pixel_khz = 148500U, .htotal = 2200U, .vblank = 45U };
    uint32_t lat[8] = { 2U, 19U, 19U, 19U, 19U, 19U, 19U, 19U };
    mb_i915_wm_load_t pload[1] = {
        { .active = true, .width = 1920U, .height = 1080U, .bytes_per_pixel = 4U,
          .tiling = MB_I915_TILING_Y_CCS },
    };
    mb_i915_wm_result_t wmr = {};
    check(mb_i915_wm_share(0U, 892U, true, &t1080, lat, pload, 1U, nullptr, &wmr) &&
              wmr.planes[0].levels[0].enabled && wmr.cursor.end == 892U,
          "i915 Skylake Y-CCS 1080p watermark allocation");
    check(mb_i915_sound_clock_reg(false, 148500U) == (9U << 16) &&
              mb_i915_sound_clock_reg(false, 297000U) ==
                  ((1U << 16) | (1U << 28) | (1U << 20) | (0x400U << 4)) &&
              mb_i915_sound_clock_reg(true, 0U) == (1U << 29),
          "i915 HDMI/DP HDA sound clock & N encoding");

    /* 6. Gen 9.5 BCS Command Checker */
    uint32_t bcs_ok[4] = { MB_I915_MI_LOAD_REGISTER_IMM | 1U, 0x22600U, 0x1234U,
                           MB_I915_MI_BATCH_BUFFER_END };
    uint32_t bcs_dst[16] = {};
    mb_i915_bcs_checked_t chk = {};
    check(mb_i915_bcs_check(bcs_ok, 4U, 0x10000ULL, bcs_dst, 16U, &chk) == MB_I915_CHECK_OK &&
              chk.word_count == 4U,
          "i915 BCS checker allows BCS GPR 0x22600");
    uint32_t bcs_bad_reg[4] = { MB_I915_MI_LOAD_REGISTER_IMM | 1U, 0x2209cU, 0x7U,
                                MB_I915_MI_BATCH_BUFFER_END };
    check(mb_i915_bcs_check(bcs_bad_reg, 4U, 0x10000ULL, bcs_dst, 16U, &chk) ==
              MB_I915_CHECK_FORBIDDEN,
          "i915 BCS checker refuses privileged ring register 0x2209c");
    uint32_t bcs_bad_len[5] = { (0x29U << 23) | 4U, 0x22600U, 0x1000U, 0U,
                                MB_I915_MI_BATCH_BUFFER_END };
    check(mb_i915_bcs_check(bcs_bad_len, 5U, 0x10000ULL, bcs_dst, 16U, &chk) ==
              MB_I915_CHECK_BROKEN,
          "i915 BCS checker refuses non-canonical command length");
    uint32_t bcs_jmp[6] = { MB_I915_MI_LOAD_REGISTER_IMM | 1U, 0x22600U, 7U,
                            MB_I915_MI_BATCH_BUFFER_START | MB_I915_MI_BATCH_PPGTT, 0x10000U, 0U };
    check(mb_i915_bcs_check(bcs_jmp, 6U, 0x10000ULL, bcs_dst, 16U, &chk) == MB_I915_CHECK_OK &&
              chk.has_back_jump,
          "i915 BCS checker allows backward PPGTT jump to verified command boundary");
    mb_i915_bcs_settle(bcs_dst, &chk, 0x123450000ULL);
    check(bcs_dst[4] == 0x23450000U && bcs_dst[5] == 1U,
          "i915 BCS settle relocates backward jump into shadow VA");

    /* 7. SSEU topology, LRC image, Execlist 2-slot priority queue, RPS & RC6 */
    mb_i915_shape_t sh = {};
    uint32_t eu_dis[3] = { 0x00000100U, 0U, 0U };
    check(mb_i915_shape_decode((1U << 25) | (1U << 23), eu_dis, &sh) &&
              mb_i915_shape_eu_count(&sh) == 23U && mb_i915_shape_power_rpcs(&sh) == 0x80000088U,
          "i915 OptiPlex i3-8100/UHD 630 23 EUs & RPCS 0x80000088");
    check(mb_i915_lrc_descriptor(0x123000U, 7U, false) == 0x700123119ULL &&
              mb_i915_lrc_descriptor(0x123000U, 7U, true) == 0x70012311dULL,
          "i915 LRC execlist descriptors");
    mb_i915_queue_t q = {};
    mb_i915_queue_init(&q);
    uint32_t s0 = 0U, s1 = 0U;
    check(mb_is_ok(mb_i915_queue_add(&q, 1U, 0, &s0)) &&
              mb_is_ok(mb_i915_queue_add(&q, 2U, 0, &s1)),
          "i915 queue add two equal-prio contexts");
    mb_i915_queue_fill(&q, s0, 1U, 64U, 72U);
    mb_i915_queue_fill(&q, s1, 1U, 64U, 72U);
    mb_i915_told_t tl[2] = {};
    check(mb_i915_queue_next_list(&q, tl) && tl[0].present && tl[0].slot == s0 && tl[1].present &&
              tl[1].slot == s1,
          "i915 queue picks s0 then s1");
    check(mb_is_ok(mb_i915_queue_event(&q, MB_I915_CSB_WAS_IDLE)), "i915 CSB WAS_IDLE");
    check(mb_i915_queue_turn_over(&q) && mb_i915_queue_next_list(&q, tl) && tl[0].slot == s1 &&
              tl[1].slot == s0 && tl[1].tail == 72U,
          "i915 timeslice turn_over rotates s1 ahead of s0 with WaIdleLiteRestore spare tail");
    check(mb_is_ok(mb_i915_queue_event(&q, MB_I915_CSB_PREEMPTED)), "i915 CSB PREEMPTED");

    mb_i915_rps_t rps = {};
    mb_i915_rps_init(&rps, (mb_i915_rps_limits_t){ 21U, 21U, 21U, 66U });
    uint64_t b0[4] = { 0ULL, 0ULL, 0ULL, 0ULL };
    uint8_t spd = 0U;
    check(mb_i915_rps_look(&rps, 5000000ULL, b0, true, false, &spd) && spd == 21U &&
              mb_i915_rps_mhz(21U) == 350U && mb_i915_rps_mhz(66U) == 1100U,
          "i915 RPS wakes at 350 MHz and maps 66 -> 1100 MHz");
    check(mb_i915_rps_look(&rps, 5500000ULL, b0, true, true, &spd) && spd == 66U,
          "i915 RPS wait-boost jumps to 1100 MHz");
    mb_i915_rc6_t rc6 = {};
    mb_i915_rc6_init(&rc6, 0U);
    check(rc6.spoilt && !mb_i915_rc6_enter(&rc6, true), "i915 RC6 refuses sleep when KEPT==0");
    mb_i915_rc6_init(&rc6, 0xbd900000U);
    check(!rc6.spoilt && !mb_i915_rc6_enter(&rc6, false) && mb_i915_rc6_enter(&rc6, true),
          "i915 RC6 enters only when idle and unspoilt");

    /* 8. Gen 9.5 Hardware Simulator (MI_STORE_DATA_IMM, XY_COLOR_BLT, hang detection) */
    mb_i915_sim_t *sim = (mb_i915_sim_t *)calloc(1U, sizeof(mb_i915_sim_t));
    check(sim != nullptr, "i915 sim alloc");
    mb_i915_sim_init(sim, MB_I915_CHIP_CFL_S_GT2);
    mb_i915_tbl_ops_t sops = {};
    mb_i915_sim_tbl_ops(sim, &sops);
    uint64_t sroot = 0ULL;
    check(mb_is_ok(mb_i915_ppgtt_create(&sops, &sim->nowhere, &sroot)), "i915 sim vm");
    uint64_t spa[2] = { MB_I915_SIM_MEM_BASE + MB_I915_PAGE,
                        MB_I915_SIM_MEM_BASE + 2ULL * MB_I915_PAGE };
    check(mb_is_ok(mb_i915_ppgtt_map(&sops, &sim->nowhere, sroot, 0x20000ULL, spa, 2U, rw_c)),
          "i915 sim map batch + target");
    check(mb_i915_sim_write_va(sim, sroot, 0x20000ULL, MB_I915_MI_STORE_DATA_IMM) &&
              mb_i915_sim_write_va(sim, sroot, 0x20004ULL, 0x21000U) &&
              mb_i915_sim_write_va(sim, sroot, 0x20008ULL, 0U) &&
              mb_i915_sim_write_va(sim, sroot, 0x2000cULL, 0x0630c0deU) &&
              mb_i915_sim_write_va(sim, sroot, 0x20010ULL, MB_I915_MI_BATCH_BUFFER_END),
          "i915 sim write batch");
    bool hung = false;
    check(mb_is_ok(mb_i915_sim_exec_batch(sim, MB_I915_ENG_RENDER, sroot, 0x20000ULL, 64U, &hung)) &&
              !hung,
          "i915 sim exec MI_STORE_DATA_IMM");
    uint32_t outv = 0U;
    check(mb_i915_sim_read_va(sim, sroot, 0x21000ULL, &outv) && outv == 0x0630c0deU,
          "i915 sim verified 4-level PPGTT store");
    /* Endless loop hang */
    check(mb_i915_sim_write_va(sim, sroot, 0x20000ULL,
                               MB_I915_MI_BATCH_BUFFER_START | MB_I915_MI_BATCH_PPGTT) &&
              mb_i915_sim_write_va(sim, sroot, 0x20004ULL, 0x20000U) &&
              mb_i915_sim_write_va(sim, sroot, 0x20008ULL, 0U),
          "i915 sim write endless hang batch");
    check(mb_is_err(mb_i915_sim_exec_batch(sim, MB_I915_ENG_RENDER, sroot, 0x20000ULL, 64U, &hung)) &&
              hung,
          "i915 sim detects endless loop hang");
    free(sim);
}

static void test_jail(void) {
    /* 1. Component name validation (FreeBSD rules: no dots, numeric must equal jid) */
    check(mb_jail_validate_component_name("web", 1U), "valid jail name");
    check(mb_jail_validate_component_name("j1", 1U), "alphanumeric jail name");
    check(!mb_jail_validate_component_name("", 1U), "empty name rejected");
    check(!mb_jail_validate_component_name("a.b", 1U), "dotted component rejected");
    check(mb_jail_validate_component_name("42", 42U), "numeric name matching jid allowed");
    check(!mb_jail_validate_component_name("42", 7U), "numeric name mismatching jid rejected");

    /* 2. Hierarchical fullname formatting */
    char full[32] = {};
    check(mb_is_ok(mb_jail_format_fullname("0", "web", full, sizeof(full))) &&
              strcmp(full, "web") == 0,
          "prison0 child fullname");
    check(mb_is_ok(mb_jail_format_fullname("web", "db", full, sizeof(full))) &&
              strcmp(full, "web.db") == 0,
          "nested child fullname");
    char tiny[4] = {};
    check(mb_jail_format_fullname("web", "db", tiny, sizeof(tiny)).code == MB_ENAMETOOLONG.code,
          "fullname overflow returns ENAMETOOLONG");

    /* 3. Allow flag & jailsys parsing */
    uint64_t bit = 0ULL;
    bool neg = false;
    check(mb_jail_parse_allow_name("allow.raw_sockets", &bit, &neg) &&
              bit == MB_JAIL_ALLOW_RAW_SOCKETS && !neg,
          "parse allow.raw_sockets");
    check(mb_jail_parse_allow_name("allow.noraw_sockets", &bit, &neg) &&
              bit == MB_JAIL_ALLOW_RAW_SOCKETS && neg,
          "parse allow.noraw_sockets");
    check(mb_jail_parse_allow_name("allow.noset_hostname", &bit, &neg) &&
              bit == MB_JAIL_ALLOW_SET_HOSTNAME && neg,
          "parse allow.noset_hostname");
    check(!mb_jail_parse_allow_name("allow.nonexistent_flag", &bit, &neg),
          "unknown allow flag rejected");

    enum mb_jail_sys mode = MB_JAIL_SYS_DISABLE;
    check(mb_jail_parse_sys_mode(0, &mode) && mode == MB_JAIL_SYS_DISABLE, "jailsys disable");
    check(mb_jail_parse_sys_mode(1, &mode) && mode == MB_JAIL_SYS_NEW, "jailsys new");
    check(mb_jail_parse_sys_mode(2, &mode) && mode == MB_JAIL_SYS_INHERIT, "jailsys inherit");
    check(!mb_jail_parse_sys_mode(99, &mode), "invalid jailsys rejected");

    /* 4. Non-VNET IPv4 containment */
    uint32_t ip4s[2] = { 0x0a00000aU /* 10.0.0.10 */, 0x0b00000aU /* 10.0.0.11 */ };
    uint32_t eff4 = 0U;
    check(mb_jail_ip4_check(MB_JAIL_SYS_DISABLE, ip4s, 2U, ip4s[0], true, &eff4).code ==
              MB_EPROTONOSUPPORT.code,
          "ip4=disable rejects bind");
    check(mb_is_ok(mb_jail_ip4_check(MB_JAIL_SYS_NEW, ip4s, 2U, 0U, true, &eff4)) &&
              eff4 == ip4s[0],
          "ip4 INADDR_ANY rewritten to primary jail IP");
    check(mb_is_ok(mb_jail_ip4_check(MB_JAIL_SYS_NEW, ip4s, 2U, 0x0100007fU, true, &eff4)) &&
              eff4 == ip4s[0],
          "ip4 loopback rewritten to primary jail IP");
    check(mb_is_ok(mb_jail_ip4_check(MB_JAIL_SYS_NEW, ip4s, 2U, ip4s[1], true, &eff4)) &&
              eff4 == ip4s[1],
          "ip4 secondary jail IP allowed");
    check(mb_jail_ip4_check(MB_JAIL_SYS_NEW, ip4s, 2U, 0x01010101U, true, &eff4).code ==
              MB_EADDRNOTAVAIL.code,
          "ip4 foreign IP bind rejected with EADDRNOTAVAIL");
    check(mb_is_ok(mb_jail_ip4_check(MB_JAIL_SYS_NEW, ip4s, 2U, 0x01010101U, false, &eff4)),
          "ip4 foreign IP connect destination allowed");

    /* 5. Non-VNET IPv6 containment */
    uint8_t ip6s[1][16] = { { 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 } };
    uint8_t zero6[16] = {};
    uint8_t lo6[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    uint8_t bad6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
    uint8_t eff6[16] = {};
    check(mb_is_ok(mb_jail_ip6_check(MB_JAIL_SYS_NEW, ip6s, 1U, zero6, true, eff6)) &&
              memcmp(eff6, ip6s[0], 16U) == 0,
          "ip6 :: rewritten to primary jail IP6");
    check(mb_is_ok(mb_jail_ip6_check(MB_JAIL_SYS_NEW, ip6s, 1U, lo6, true, eff6)) &&
              memcmp(eff6, ip6s[0], 16U) == 0,
          "ip6 ::1 rewritten to primary jail IP6");
    check(mb_jail_ip6_check(MB_JAIL_SYS_NEW, ip6s, 1U, bad6, true, eff6).code ==
              MB_EADDRNOTAVAIL.code,
          "ip6 foreign bind rejected");

    /* 6. Privilege gating & children.max */
    check(!mb_jail_priv_allowed(10U /* MB_PRIV_NET_ADMIN */, MB_JAIL_ALLOW_DEFAULT, false),
          "non-VNET jail denies NET_ADMIN");
    check(mb_jail_priv_allowed(10U /* MB_PRIV_NET_ADMIN */, MB_JAIL_ALLOW_DEFAULT, true),
          "VNET jail grants NET_ADMIN");
    check(mb_jail_priv_allowed(11U /* MB_PRIV_SYSCTL_WRITE */, MB_JAIL_ALLOW_DEFAULT, false),
          "default jail allows hostname write");
    check(!mb_jail_priv_allowed(11U /* MB_PRIV_SYSCTL_WRITE */, 0ULL, false),
          "noset_hostname denies hostname write");
    check(!mb_jail_priv_allowed(6U /* MB_PRIV_VFS_MOUNT */, MB_JAIL_ALLOW_DEFAULT, true),
          "default jail denies VFS_MOUNT");
    check(mb_jail_priv_allowed(6U /* MB_PRIV_VFS_MOUNT */,
                               MB_JAIL_ALLOW_DEFAULT | MB_JAIL_ALLOW_MOUNT, false),
          "allow.mount grants VFS_MOUNT");
    check(!mb_jail_priv_allowed(13U /* MB_PRIV_KLD_LOAD */, UINT64_MAX, true),
          "jail always denies kernel module load");
    check(mb_jail_can_create_child(0U, 2U) && mb_jail_can_create_child(1U, 2U) &&
              !mb_jail_can_create_child(2U, 2U) && !mb_jail_can_create_child(0U, 0U),
          "children.max enforcement");
}

static void test_security(void) {
    /* 1. BSM v11 binary record encode, validate, and preselect */
    mb_bsm_record_args_t a = {
        .event = 72U,
        .sec = 1766800123U,
        .msec = 456U,
        .auid = 1001U,
        .euid = 0U,
        .egid = 0U,
        .ruid = 0U,
        .rgid = 0U,
        .pid = 42U,
        .asid = 99U,
        .path = "/etc/passwd",
        .text = "c2-audit-test",
        .ret_status = 0U,
        .ret_val = 3U,
    };
    uint8_t rec[512] = {};
    size_t rlen = 0U;
    check(mb_is_ok(mb_bsm_encode_record(&a, rec, sizeof(rec), &rlen)) && rlen > 68U,
          "bsm encode record");
    uint16_t ev = 0U;
    check(mb_bsm_validate_record(rec, rlen, &ev) && ev == 72U, "bsm validate record");
    rec[rlen - 5U] ^= 0xffU; /* corrupt trailer magic */
    check(!mb_bsm_validate_record(rec, rlen, nullptr), "bsm rejects corrupt trailer");
    check(mb_bsm_preselect(0x01U, 0x01U, 0x00U, true) &&
              !mb_bsm_preselect(0x01U, 0x01U, 0x00U, false) &&
              mb_bsm_preselect(0x02U, 0x00U, 0x02U, false),
          "bsm preselect success/failure masks");

    /* 2. MAC Biba integrity labels & dominance */
    mb_biba_label_t l_hi = {}, l_lo = {}, l_eq = {}, l_g = {};
    check(mb_biba_parse("biba/high", &l_hi) && l_hi.type == MB_BIBA_HIGH, "biba high");
    check(mb_biba_parse("low", &l_lo) && l_lo.type == MB_BIBA_LOW, "biba low");
    check(mb_biba_parse("biba/equal(equal-equal)", &l_eq) && l_eq.type == MB_BIBA_EQUAL,
          "biba equal with range");
    check(mb_biba_parse("biba/100", &l_g) && l_g.type == MB_BIBA_GRADE && l_g.grade == 100U,
          "biba grade 100");
    check(!mb_biba_parse("biba/notagrade", &l_g), "biba invalid rejected");
    char fbuf[32] = {};
    check(mb_is_ok(mb_biba_format(&l_hi, fbuf, sizeof(fbuf))) && strcmp(fbuf, "biba/high") == 0,
          "biba format high");
    check(mb_biba_check_vnode(l_lo, l_hi, true, false).code == MB_OK.code,
          "biba low can read high");
    check(mb_biba_check_vnode(l_lo, l_hi, false, true).code == MB_EACCES.code,
          "biba low cannot write high (no write-up)");
    check(mb_biba_check_vnode(l_hi, l_lo, true, false).code == MB_EACCES.code,
          "biba high cannot read low (no read-down)");
    check(mb_biba_check_vnode(l_hi, l_lo, false, true).code == MB_OK.code,
          "biba high can write low");

    /* 3. MAC bsdextended (ugidfw) rule evaluation */
    mb_ugidfw_rule_t ugr[2] = {
        {
            .active = true,
            .s_flags = MB_UGIDFW_S_UID,
            .s_uid_min = 1001U,
            .s_uid_max = 1001U,
            .o_flags = MB_UGIDFW_O_UID | MB_UGIDFW_O_TYPE,
            .o_uid_min = 0U,
            .o_uid_max = 0U,
            .o_type = MB_UGIDFW_TYPE_REG,
            .mode = MB_UGIDFW_STAT, /* deny read & write */
        },
    };
    mb_ugidfw_subj_t s1 = { .uid = 1001U, .gid = 1001U, .jail_id = 0U };
    mb_ugidfw_subj_t s2 = { .uid = 1002U, .gid = 1002U, .jail_id = 0U };
    mb_ugidfw_obj_t o1 = { .uid = 0U, .gid = 0U, .type_bit = MB_UGIDFW_TYPE_REG };
    check(mb_ugidfw_eval_rules(ugr, 1U, &s1, &o1, MB_UGIDFW_READ, true).code == MB_EACCES.code,
          "ugidfw denies uid 1001 reading uid 0 reg file");
    check(mb_ugidfw_eval_rules(ugr, 1U, &s1, &o1, MB_UGIDFW_STAT, true).code == MB_OK.code,
          "ugidfw allows stat when permitted by mode");
    check(mb_ugidfw_eval_rules(ugr, 1U, &s2, &o1, MB_UGIDFW_READ, true).code == MB_OK.code,
          "ugidfw unaffected for uid 1002");

    /* 4. MAC portacl parser */
    const char *pacl = "uid:1001:tcp:80,gid:80:udp:53";
    check(mb_portacl_check(pacl, 1001U, 1001U, true, 80U), "portacl uid tcp 80 allow");
    check(!mb_portacl_check(pacl, 1001U, 1001U, false, 80U), "portacl uid udp 80 deny");
    check(mb_portacl_check(pacl, 2000U, 80U, false, 53U), "portacl gid udp 53 allow");
    check(!mb_portacl_check(pacl, 2000U, 99U, false, 53U), "portacl non-matching deny");

    /* 5. RCTL rule parser, formatter, and filter matching */
    mb_rctl_rule_t r1 = {}, rf = {};
    check(mb_is_ok(mb_rctl_parse_rule("process:42:openfiles:deny=10", false, &r1)) &&
              r1.subject == MB_RCTL_SUBJ_PROCESS && r1.subject_num_id == 42LL &&
              r1.resource == MB_RCTL_RES_OPENFILES && r1.action == MB_RCTL_ACT_DENY &&
              r1.amount == 10LL,
          "rctl parse rule");
    char rbuf[128] = {};
    check(mb_is_ok(mb_rctl_format_rule(&r1, rbuf, sizeof(rbuf))) &&
              strcmp(rbuf, "process:42:openfiles:deny=10") == 0,
          "rctl format canonical rule");
    check(mb_is_ok(mb_rctl_parse_rule("process:42:", true, &rf)) &&
              mb_rctl_rule_matches_filter(&r1, &rf),
          "rctl filter match");
    check(mb_is_ok(mb_rctl_parse_rule("user:42:", true, &rf)) &&
              !mb_rctl_rule_matches_filter(&r1, &rf),
          "rctl filter non-match");
    check(mb_rctl_action_signal(MB_RCTL_ACT_SIGKILL) == 9 &&
              mb_rctl_action_signal(MB_RCTL_ACT_SIGXCPU) == 24,
          "rctl signal mapping");
}

static bool test_pf_tbl_cb(void *ctx, const char *tblname, uint8_t af,
                           const uint8_t addr[static 16]) {
    const mb_pf_table_entry_t *ents = (const mb_pf_table_entry_t *)ctx;
    if (strcmp(tblname, "blocked") != 0) {
        return false;
    }
    return mb_pf_table_match(ents, 2U, af, addr);
}

static void test_pf_viface(void) {
    /* 1. Build a valid IPv4 + TCP SYN packet and parse it */
    uint8_t pkt[40] = {
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 64, 6, 0, 0,
        10, 20, 0, 2,   /* src 10.20.0.2 */
        10, 20, 0, 1,   /* dst 10.20.0.1 */
        0x30, 0x39,     /* sport 12345 */
        0x00, 0x50,     /* dport 80 */
        0, 0, 0, 1, 0, 0, 0, 0,
        0x50, 0x02,     /* doff=5, SYN */
        0x72, 0x10, 0, 0, 0, 0,
    };
    uint16_t ipcs = mb_inet_cksum(pkt, 20U);
    mb_be16_write(pkt + 10U, ipcs);
    uint32_t src_be = 0U, dst_be = 0U;
    memcpy(&src_be, pkt + 12U, 4U);
    memcpy(&dst_be, pkt + 16U, 4U);
    uint16_t tcpcs = mb_inet_pseudo4_cksum(src_be, dst_be, 6U, pkt + 20U, 20U);
    mb_be16_write(pkt + 36U, tcpcs);

    mb_pf_pdesc_t pd = {};
    check(mb_pf_parse_pkt(pkt, sizeof(pkt), &pd) && pd.af == MB_PF_AF_INET && pd.proto == 6U &&
              pd.sport == 12345U && pd.dport == 80U && pd.tcp_flags == 0x02U,
          "pf parse IPv4 TCP SYN");

    /* 2. Table LPM with negated CIDR exception: 10.20.0.0/24 minus !10.20.0.2/32 */
    mb_pf_table_entry_t tbl[2] = {
        { .af = MB_PF_AF_INET, .prefix_len = 24U, .neg = 0U, .addr = { 10, 20, 0, 0 } },
        { .af = MB_PF_AF_INET, .prefix_len = 32U, .neg = 1U, .addr = { 10, 20, 0, 2 } },
    };
    uint8_t ip_exempt[16] = { 10, 20, 0, 2 };
    uint8_t ip_blocked[16] = { 10, 20, 0, 3 };
    check(!mb_pf_table_match(tbl, 2U, MB_PF_AF_INET, ip_exempt), "pf table negated /32 exempts");
    check(mb_pf_table_match(tbl, 2U, MB_PF_AF_INET, ip_blocked), "pf table /24 matches .3");

    /* 3. Rule evaluation: last-match-wins + quick short-circuit + port ops */
    mb_pf_rule_core_t rules[3] = {};
    rules[0].action = MB_PF_DROP;
    rules[0].direction = MB_PF_IN;
    rules[1].action = MB_PF_PASS;
    rules[1].direction = MB_PF_IN;
    rules[1].quick = 1U;
    rules[1].af = MB_PF_AF_INET;
    rules[1].proto = 6U;
    rules[1].dst.port_op = MB_PF_OP_EQ;
    rules[1].dst.port[0] = 80U;
    rules[2].action = MB_PF_DROP;
    rules[2].direction = MB_PF_IN;
    rules[2].src.addr_type = MB_PF_ADDR_TABLE;
    memcpy(rules[2].src.tblname, "blocked", 8U);

    int32_t midx = -1;
    check(mb_pf_eval_rules(rules, 3U, &pd, MB_PF_IN, "epair0a", test_pf_tbl_cb, nullptr, tbl,
                           &midx) == MB_PF_PASS &&
              midx == 1,
          "pf quick pass on tcp/80 short-circuits");
    pd.dport = 443U;
    check(mb_pf_eval_rules(rules, 3U, &pd, MB_PF_IN, "epair0a", test_pf_tbl_cb, nullptr, tbl,
                           &midx) == MB_PF_DROP &&
              midx == 0,
          "pf falls back to block on tcp/443");

    /* 4. TCP stateful FSM transitions */
    uint8_t ss = MB_PF_TCPS_CLOSED, ds = MB_PF_TCPS_CLOSED;
    mb_pf_tcp_state_advance(&ss, &ds, 0x02U, true);  /* SYN */
    mb_pf_tcp_state_advance(&ss, &ds, 0x12U, false); /* SYN+ACK */
    mb_pf_tcp_state_advance(&ss, &ds, 0x10U, true);  /* ACK */
    check(ss == MB_PF_TCPS_ESTABLISHED && ds == MB_PF_TCPS_ESTABLISHED, "pf TCP FSM established");

    /* 5. RFC 1624 NAT/RDR IPv4 rewrite preserves valid IP & TCP checksums */
    uint8_t nat_ip[4] = { 198, 51, 100, 1 };
    uint32_t nat_ip_be = 0U;
    memcpy(&nat_ip_be, nat_ip, 4U);
    check(mb_pf_rewrite_ipv4(pkt, sizeof(pkt), true, nat_ip_be, true, 54321U),
          "pf RFC 1624 SNAT rewrite");
    check(mb_inet_cksum(pkt, 20U) == 0U, "pf SNAT IPv4 header checksum valid");
    check(mb_inet_pseudo4_cksum(nat_ip_be, dst_be, 6U, pkt + 20U, 20U) == 0U,
          "pf SNAT TCP checksum valid");

    /* 6. Bridge L2 FDB learning, lookup, aging, and flush */
    mb_bridge_fdb_t fdb = {};
    mb_bridge_fdb_init(&fdb, 64U, 10U);
    uint8_t m1[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint8_t mcast[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
    mb_bridge_fdb_learn(&fdb, m1, 3U, 100ULL, false);
    mb_bridge_fdb_learn(&fdb, mcast, 3U, 100ULL, false);
    uint32_t out_port = 0U;
    check(mb_bridge_fdb_lookup(&fdb, m1, 105ULL, &out_port) && out_port == 3U,
          "bridge FDB learns unicast MAC");
    check(!mb_bridge_fdb_lookup(&fdb, mcast, 105ULL, &out_port),
          "bridge FDB ignores multicast src MAC");
    check(!mb_bridge_fdb_lookup(&fdb, m1, 111ULL, &out_port), "bridge FDB expires after timeout");

    /* 7. 802.1Q VLAN encap & decap round-trip */
    uint8_t eth[60] = {};
    eth[12] = 0x08U;
    eth[13] = 0x00U;
    eth[14] = 0x45U;
    uint8_t tagged[64] = {}, untagged[64] = {};
    size_t tlen = 0U, ulen = 0U;
    uint16_t tpid = 0U, vid = 0U;
    uint8_t pcp = 0U;
    check(mb_vlan_encap(eth, sizeof(eth), MB_VLAN_TPID_8021Q, 100U, 3U, tagged, sizeof(tagged),
                        &tlen) &&
              tlen == sizeof(eth) + 4U,
          "vlan 802.1Q encap");
    check(mb_vlan_decap(tagged, tlen, &tpid, &vid, &pcp, untagged, sizeof(untagged), &ulen) &&
              tpid == MB_VLAN_TPID_8021Q && vid == 100U && pcp == 3U && ulen == sizeof(eth) &&
              memcmp(untagged, eth, sizeof(eth)) == 0,
          "vlan 802.1Q decap round-trip");

    /* 8. lagg failover, roundrobin, and loadbalance port selection */
    uint32_t ports[2] = { 4U, 5U };
    uint32_t rr = 0U, chosen = 0U;
    check(mb_lagg_select_port(MB_LAGG_PROTO_FAILOVER, ports, 2U, eth, sizeof(eth), 7U, &rr,
                              &chosen) &&
              chosen == 4U,
          "lagg failover selects primary port");
    check(mb_lagg_select_port(MB_LAGG_PROTO_ROUNDROBIN, ports, 2U, eth, sizeof(eth), 7U, &rr,
                              &chosen) &&
              chosen == 4U,
          "lagg RR step 0");
    check(mb_lagg_select_port(MB_LAGG_PROTO_ROUNDROBIN, ports, 2U, eth, sizeof(eth), 7U, &rr,
                              &chosen) &&
              chosen == 5U,
          "lagg RR step 1");
    uint32_t c1 = 0U, c2 = 0U;
    check(mb_lagg_select_port(MB_LAGG_PROTO_LOADBALANCE, ports, 2U, eth, sizeof(eth), 7U, &rr,
                              &c1) &&
              mb_lagg_select_port(MB_LAGG_PROTO_LOADBALANCE, ports, 2U, eth, sizeof(eth), 7U, &rr,
                                  &c2) &&
              c1 == c2,
          "lagg loadbalance deterministic per-flow hash");
}

static void test_dma_safety_and_riscv(void) {
    /* 1. Policy resolution: IOMMU vs bounce+reset vs untrusted */
    mb_dma_policy_t p_iommu = mb_dma_resolve_policy(true, true, true, 0ULL, UINT64_MAX, 64U);
    check(p_iommu.iso_mode == MB_DMA_ISO_IOMMU && !p_iommu.force_bounce, "IOMMU policy");
    check(mb_dma_plan_sync(&p_iommu, MB_DMA_DIR_TO_DEV, true) == MB_CACHE_OP_NONE,
          "coherent sync is NONE");

    mb_dma_policy_t p_k1 = mb_dma_resolve_policy(false, false, true, 0ULL, 0xffffffffULL, 64U);
    check(p_k1.iso_mode == MB_DMA_ISO_BOUNCE_RESET && p_k1.force_bounce &&
              p_k1.cache_line_bytes == 64U,
          "K1 non-IOMMU non-coherent policy");
    check(mb_dma_plan_sync(&p_k1, MB_DMA_DIR_TO_DEV, true) == MB_CACHE_OP_CLEAN,
          "TO_DEV pre-DMA clean");
    check(mb_dma_plan_sync(&p_k1, MB_DMA_DIR_TO_DEV, false) == MB_CACHE_OP_NONE,
          "TO_DEV post-DMA none");
    check(mb_dma_plan_sync(&p_k1, MB_DMA_DIR_FROM_DEV, true) == MB_CACHE_OP_CLEAN_INVALIDATE,
          "FROM_DEV pre-DMA clean+inval");
    check(mb_dma_plan_sync(&p_k1, MB_DMA_DIR_FROM_DEV, false) == MB_CACHE_OP_INVALIDATE,
          "FROM_DEV post-DMA inval");
    check(mb_dma_plan_sync(&p_k1, MB_DMA_DIR_BIDIR, true) == MB_CACHE_OP_CLEAN_INVALIDATE &&
              mb_dma_plan_sync(&p_k1, MB_DMA_DIR_BIDIR, false) == MB_CACHE_OP_INVALIDATE,
          "BIDIR pre/post sync");

    mb_dma_policy_t p_untrusted = mb_dma_resolve_policy(false, false, false, 0ULL, 0xffffffffULL, 32U);
    check(p_untrusted.iso_mode == MB_DMA_ISO_UNTRUSTED && p_untrusted.cache_line_bytes == 64U,
          "untrusted policy + min 64B line clamp");

    /* 2. Alignment & 32-bit/40-bit bus reachability */
    check(mb_dma_align_bounce_size(1U, 64U) == 64U && mb_dma_align_bounce_size(65U, 64U) == 128U &&
              mb_dma_align_bounce_size(0U, 64U) == 0U &&
              mb_dma_align_bounce_size(SIZE_MAX, 64U) == 0U,
          "bounce cache-line alignment + overflow check");
    check(mb_dma_range_reachable(0x80000000ULL, 0ULL, 4096U, 0xffffffffULL), "32-bit reachable");
    check(!mb_dma_range_reachable(0x100000000ULL, 0ULL, 4096U, 0xffffffffULL),
          "4 GiB+ unreachable by 32-bit K1 DMA");
    check(mb_dma_range_reachable(0x100000000ULL, 0ULL, 4096U, 0xffffffffffULL),
          "4 GiB+ reachable by 40-bit K3 DMA");
    check(mb_dma_max_phys_addr(0x10000000ULL, 0xffffffffULL) == 0xefffffffULL,
          "max_phys_addr with bus_offset");

    /* 3. Quarantine ceiling enforcement (blocks non-IOMMU, never blocks IOMMU) */
    mb_dma_quarantine_state_t qs = {};
    mb_dma_quarantine_init(&qs, 4ULL);
    check(mb_dma_quarantine_can_alloc(&qs, &p_k1, 2ULL), "under ceiling allowed");
    mb_dma_quarantine_record(&qs, 4ULL);
    check(qs.ceiling_tripped && qs.quarantine_events == 1ULL, "ceiling tripped");
    check(!mb_dma_quarantine_can_alloc(&qs, &p_k1, 1ULL) && qs.rejected_allocs == 1ULL,
          "non-IOMMU rejected past ceiling");
    check(mb_dma_quarantine_can_alloc(&qs, &p_iommu, 16ULL),
          "IOMMU device unaffected by non-IOMMU quarantine ceiling");

    /* 4. RISC-V ISA string & FDT extension-list parsers */
    static const char k1_isa[] = "rv64imafdcbv_zicbom_zicond_sstc_svpbmt_svinval_svnapot";
    uint64_t b1 = mb_riscv_parse_isa_str(k1_isa, sizeof(k1_isa) - 1U);
    check((b1 & (MB_ISA_RV_I | MB_ISA_RV_M | MB_ISA_RV_A | MB_ISA_RV_F | MB_ISA_RV_D |
                 MB_ISA_RV_C | MB_ISA_RV_B | MB_ISA_RV_V | MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC |
                 MB_ISA_RV_SVPBMT | MB_ISA_RV_SVINVAL | MB_ISA_RV_SVNAPOT | MB_ISA_RV_ZICOND)) ==
              b1 &&
              (b1 & MB_ISA_RV_ZICBOM) != 0ULL && (b1 & MB_ISA_RV_SSTC) != 0ULL &&
              (b1 & MB_ISA_RV_V) != 0ULL,
          "K1 ISA string parse");

    static const uint8_t k3_exts[] = "i\0m\0a\0f\0d\0c\0v\0h\0zba\0zicbom\0sstc\0xsmt";
    uint64_t b3 = mb_riscv_parse_ext_list(k3_exts, sizeof(k3_exts));
    check((b3 & (MB_ISA_RV_V | MB_ISA_RV_H | MB_ISA_RV_B | MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC |
                 MB_ISA_RV_AI_MATRIX)) ==
              (MB_ISA_RV_V | MB_ISA_RV_H | MB_ISA_RV_B | MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC |
               MB_ISA_RV_AI_MATRIX),
          "K3 FDT extension list parse");

    /* 5. Asymmetric K3 hart scheduler placement & steal ISA guard */
    mb_sched_cpu_info_t harts[4] = {
        { .cpu_id = 0U, .cls = MB_CPU_CLASS_PERF, .base_capacity = 1024U, .thermal_ceiling = 1024U,
          .isa_features = MB_ISA_RV_V | MB_ISA_RV_AI_MATRIX, .load_nr = 3U, .online = true },
        { .cpu_id = 1U, .cls = MB_CPU_CLASS_PERF, .base_capacity = 1024U, .thermal_ceiling = 1024U,
          .isa_features = MB_ISA_RV_V | MB_ISA_RV_AI_MATRIX, .load_nr = 2U, .online = true },
        { .cpu_id = 2U, .cls = MB_CPU_CLASS_MID, .base_capacity = 768U, .thermal_ceiling = 768U,
          .isa_features = MB_ISA_RV_V, .load_nr = 0U, .online = true },
        { .cpu_id = 3U, .cls = MB_CPU_CLASS_MID, .base_capacity = 768U, .thermal_ceiling = 768U,
          .isa_features = MB_ISA_RV_V, .load_nr = 0U, .online = true },
    };
    mb_sched_task_info_t ai_t = {
        .base_prio = 128U,
        .util_avg = 700U,
        .required_isa = MB_ISA_RV_V | MB_ISA_RV_AI_MATRIX,
        .last_cpu = 2U,
    };
    uint32_t picked = mb_sched_pick_cpu(harts, 4U, &ai_t);
    check(picked == 1U, "AI task must land on AI-capable hart even when non-AI harts are idle");
    check(mb_sched_cpu_supports_isa(&harts[0], ai_t.required_isa) &&
              !mb_sched_cpu_supports_isa(&harts[2], ai_t.required_isa),
          "asymmetric hart ISA support guard");

    /* 6. SpacemiT APMU, EMAC 32-bit, DWMAC 64-bit, and APLIC register encoders */
    uint32_t clk = mb_spacemit_apmu_clk_word(0U, 2U, 8U, 3U, 1U, 5U, 3U, 4U, true, 1U, true);
    check((clk & (1U << 4)) != 0U && (clk & (1U << 1)) != 0U && ((clk >> 8) & 7U) == 2U,
          "APMU clk/reset encode");

    mb_spacemit_emac_desc_t ed = {};
    check(mb_is_err(mb_spacemit_emac_desc_encode(0x100000000ULL, 1500U, true, true, false, &ed)),
          "K1 EMAC must reject >32-bit DMA address");
    check(mb_is_ok(mb_spacemit_emac_desc_encode(0x80001000ULL, 1500U, true, true, true, &ed)) &&
              mb_spacemit_emac_desc_hw_owned(&ed) && ed.buf1_addr == 0x80001000U,
          "K1 EMAC 32-bit descriptor encode");

    mb_dwmac_desc_t dd = {};
    check(mb_is_ok(mb_dwmac_desc_encode(0x180001000ULL, 1514U, true, true, &dd)) &&
              mb_dwmac_desc_hw_owned(&dd) && dd.des1 == 1U && dd.des0 == 0x80001000U,
          "K3 DWMAC 64-bit descriptor encode");

    check(mb_aplic_sourcecfg_word(MB_APLIC_SM_LEVEL_HIGH, false, 0U) == 6U &&
              mb_aplic_sourcecfg_word(MB_APLIC_SM_INACTIVE, true, 3U) == ((1U << 10) | 3U),
          "APLIC sourcecfg encode");
}

static void test_m10_boards_and_qcom(void) {
    /* 1. Qualcomm SC8280XP Command DB + ARC vlvl->hlvl + RPMh VRM collision guard */
    uint8_t db_buf[2048];
    size_t db_len = 0U;
    check(mb_is_ok(mb_qcom_cmd_db_build_sc8280xp(db_buf, sizeof(db_buf), &db_len)),
          "build sc8280xp cmd-db");
    mb_span_t db = { db_buf, db_len };
    check(mb_is_ok(mb_qcom_cmd_db_validate(db)), "validate sc8280xp cmd-db");

    mb_qcom_cmd_db_entry_t cx = {}, gfx = {}, sh0 = {};
    check(mb_is_ok(mb_qcom_cmd_db_lookup(db, "cx.lvl", &cx)) && cx.addr == 0x30000U &&
              cx.slave_id == MB_QCOM_SLV_ARC,
          "cmd-db lookup cx.lvl");
    check(mb_is_ok(mb_qcom_cmd_db_lookup(db, "gfx.lvl", &gfx)) && gfx.addr == 0x30050U,
          "cmd-db lookup gfx.lvl");
    check(mb_is_ok(mb_qcom_cmd_db_lookup(db, "SH0", &sh0)) && sh0.addr == 0x50004U &&
              sh0.slave_id == MB_QCOM_SLV_BCM,
          "cmd-db lookup SH0");
    uint32_t hlvl = 99U;
    check(mb_is_ok(mb_qcom_arc_vlvl_to_hlvl(&cx, 0U, &hlvl)) && hlvl == 0U, "ARC off -> hlvl 0");
    check(mb_is_ok(mb_qcom_arc_vlvl_to_hlvl(&cx, 48U, &hlvl)) && hlvl == 2U,
          "cx.lvl skips retention=16 -> hlvl 2 (64)");
    check(mb_is_ok(mb_qcom_arc_vlvl_to_hlvl(&gfx, 64U, &hlvl)) && hlvl == 1U,
          "gfx.lvl has no retention -> hlvl 1 (64)");

    /* RPMh active TCS + VRM 16-byte resource group collision guard */
    check(mb_qcom_rpmh_addr_conflicts(0x40010U, 0x40014U), "VRM +0 and +4 conflict");
    check(!mb_qcom_rpmh_addr_conflicts(0x40010U, 0x40020U), "distinct VRM regs do not conflict");
    mb_qcom_rpmh_ctrl_t rc = {};
    mb_qcom_rpmh_init(&rc);
    mb_qcom_rpmh_cmd_t vc0 = { .addr = 0x40010U, .data = 1000U, .is_write = true, .resp_req = true };
    mb_qcom_rpmh_cmd_t vc1 = { .addr = 0x40014U, .data = 1U, .is_write = true, .resp_req = true };
    uint8_t t0 = 0U, t1 = 0U;
    check(mb_is_ok(mb_qcom_rpmh_begin(&rc, &vc0, 1U, &t0)), "rpmh begin t0");
    check(mb_qcom_rpmh_begin(&rc, &vc1, 1U, &t1).code == MB_EBUSY.code && rc.conflicts_blocked == 1U,
          "rpmh blocks colliding VRM vote");
    check(mb_is_ok(mb_qcom_rpmh_complete(&rc, t0, false)), "rpmh complete t0");
    check(mb_is_ok(mb_qcom_rpmh_begin(&rc, &vc1, 1U, &t1)) &&
              mb_is_ok(mb_qcom_rpmh_complete(&rc, t1, false)),
          "rpmh allows after completion");

    /* 2. SCM SMC64, PAS lifecycle, SMEM v12 ($TOC/$PRT/socinfo), GLINK ring, EPSS & TSENS v2 */
    check(mb_qcom_scm_fnid(false, MB_QCOM_SCM_SVC_PIL, MB_QCOM_SCM_PIL_INIT_IMAGE) == 0x42000201U,
          "SCM PIL_INIT_IMAGE FNID");
    uint8_t types[2] = { MB_QCOM_SCM_VAL, MB_QCOM_SCM_RW };
    check(mb_qcom_scm_arginfo(2U, types) == 0x82U, "SCM arginfo (VAL, RW)");
    check(mb_qcom_scm_status_to_errno(-12).code == MB_EBUSY.code &&
              mb_qcom_scm_status_to_errno(1).code == MB_EAGAIN.code,
          "SCM status decode");

    uint8_t *smem = calloc(1U, 0x10000U);
    check(smem != nullptr, "alloc smem");
    check(mb_is_ok(mb_qcom_smem_init_synthetic(smem, 0x10000U)), "init smem v12");
    mb_qcom_smem_info_t sinfo = {};
    check(mb_is_ok(mb_qcom_smem_validate((mb_span_t){ smem, 0x10000U }, &sinfo)) &&
              sinfo.version == 12U && sinfo.num_partitions == 2U,
          "validate smem v12");
    mb_span_t soc_span = {};
    mb_qcom_socinfo_t soc = {};
    check(mb_is_ok(mb_qcom_smem_find_item((mb_span_t){ smem, 0x10000U }, MB_QCOM_SMEM_HOST_GLOBAL,
                                          MB_QCOM_SMEM_ITEM_SOCINFO, &soc_span)) &&
              mb_is_ok(mb_qcom_smem_parse_socinfo(soc_span, &soc)) &&
              soc.id == MB_QCOM_SOC_SC8280XP,
          "smem item 137 socinfo=449");
    uint32_t gl_off = 0U;
    check(mb_is_ok(mb_qcom_smem_alloc_uncached(smem, 0x10000U, MB_QCOM_SMEM_HOST_ADSP,
                                               MB_QCOM_SMEM_ITEM_GLINK_FIFO, 16U, &gl_off)) &&
              gl_off > 0x7000U,
          "smem uncached alloc in APPS<->ADSP partition");
    free(smem);

    uint32_t s_fw[40], s_vw[40], g_fw[40], g_vw[40];
    mb_qcom_epss_build_sc8280xp(false, s_fw, s_vw);
    mb_qcom_epss_build_sc8280xp(true, g_fw, g_vw);
    mb_qcom_epss_lut_t slut = {}, glut = {};
    mb_qcom_epss_parse_lut(s_fw, s_vw, 40U, &slut);
    mb_qcom_epss_parse_lut(g_fw, g_vw, 40U, &glut);
    check(slut.count == 21U && slut.opps[0].freq_khz == 300000U &&
              slut.opps[20].freq_khz == 2438400U,
          "EPSS0 Silver 21 OPPs incl SRC=0 300MHz");
    check(glut.count == 21U && glut.opps[0].freq_khz == 825600U &&
              glut.opps[20].freq_khz == 2995200U,
          "EPSS1 Gold 21 OPPs");

    int32_t tmc = 0;
    check(mb_is_ok(mb_qcom_tsens_decode(0x00600133U, &tmc)) && tmc == 30700,
          "TSENS v2 0x00600133 -> 30.7 C");
    check(mb_qcom_tsens_decode(0x00000133U, &tmc).code == MB_EAGAIN.code,
          "TSENS v2 invalid bit21=0 rejected");
    check(mb_is_ok(mb_qcom_tsens_decode(0x00200fceU, &tmc)) && tmc == -5000,
          "TSENS v2 negative 12-bit signed temp (-5.0 C)");

    /* 3. Apple SMC & Mac Pro 6,1 Unified Thermal Core (1x CPU + 2x D700 + 1x SMC fan) */
    uint8_t sp_hot[2] = { 0x55U, 0x80U }; /* 85.5 C */
    uint8_t sp_absent[2] = { 0x81U, 0x00U };
    uint8_t sp_zero[2] = { 0x00U, 0x00U };
    check(mb_is_ok(mb_asmc_decode_sp78(sp_hot, &tmc)) && tmc == 85500, "ASMC sp78 85.5 C");
    check(mb_is_err(mb_asmc_decode_sp78(sp_absent, &tmc)), "ASMC -127 C absent rejected");
    check(mb_is_err(mb_asmc_decode_sp78(sp_zero, &tmc)), "ASMC 0 C suspect rejected");
    uint8_t fpe[2] = {};
    mb_asmc_encode_fpe2(1450U, fpe);
    check(mb_asmc_decode_fpe2(fpe) == 1450U, "ASMC fpe2 round-trip");

    mb_asmc_state_t smc = {};
    mb_asmc_state_init(&smc, 790U, 1900U);
    uint16_t applied = 0U;
    check(mb_asmc_set_fan_manual(&smc, 0U, true, -1, &applied).code == MB_ERANGE.code,
          "ASMC rejects negative RPM");
    check(mb_asmc_set_fan_manual(&smc, 0U, true, 20000, &applied).code == MB_ERANGE.code,
          "ASMC rejects >=16384 RPM wrap");
    check(mb_is_ok(mb_asmc_set_fan_manual(&smc, 0U, true, 200, &applied)) && applied == 790U,
          "ASMC clamps to F0Mn");
    check(mb_is_ok(mb_asmc_set_fan_manual(&smc, 0U, true, 4000, &applied)) && applied == 1900U,
          "ASMC clamps to F0Mx");
    mb_asmc_restore_auto(&smc);
    check(smc.auto_restored && smc.manual_mask == 0U, "ASMC auto restore");

    mb_macpro61_core_t mp = {};
    mb_macpro61_core_init(&mp);
    mp.cpu_temp_mc = 84000;
    mp.gpu0_temp_mc = 89000;
    mp.gpu1_temp_mc = 85000;
    mp.cpu_demand_pct = 100U;
    mp.gpu0_demand_pct = 100U;
    mp.gpu1_demand_pct = 100U;
    mb_macpro61_core_step(&mp);
    check((mp.cpu_budget_mw + mp.gpu0_budget_mw + mp.gpu1_budget_mw) <= mp.group_budget_mw &&
              mp.gpu0_plimit && mp.gpu1_plimit && mp.fan_target_rpm == mp.fan_max_rpm,
          "MacPro6,1 shared heatsink clamps BOTH D700s + max fan");

    /* 4. VisionFive 2 (JH7110): uncached alias, PMU domain 0/1 refusal, 1500 MHz voltage guard */
    uint64_t alias = 0ULL;
    check(mb_is_ok(mb_jh7110_uncached_alias(0x080000000ULL, &alias)) && alias == 0x480000000ULL,
          "JH7110 uncached DRAM alias +0x4_0000_0000");
    check(mb_is_err(mb_jh7110_uncached_alias(0x300000000ULL, &alias)),
          "JH7110 rejects folded address above 8 GiB");
    mb_jh7110_pmu_seq_t pseq = {};
    check(mb_jh7110_pmu_plan(MB_JH7110_PMU_SYSTOP, false, 0x03U, &pseq).code == MB_EPERM.code &&
              mb_jh7110_pmu_plan(MB_JH7110_PMU_CPU, false, 0x03U, &pseq).code == MB_EPERM.code,
          "JH7110 PMU refuses turning off domains 0 & 1");
    check(mb_is_ok(mb_jh7110_pmu_plan(MB_JH7110_PMU_VOUT, true, 0x03U, &pseq)) && !pseq.noop &&
              pseq.sw_reg_off == 0x0cU && pseq.enc_seq[1] == 0x05U && pseq.enc_seq[2] == 0x50U,
          "JH7110 PMU VOUT power-on sequence");
    mb_jh7110_dvfs_plan_t dplan = {};
    check(mb_is_ok(mb_jh7110_dvfs_select(500000U, 1500000U, false, 800U, 1500000U, &dplan)) &&
              dplan.blocked_1500mhz && dplan.granted_khz == 750000U,
          "JH7110 blocks 1500 MHz without 1.04 V PMIC");
    check(mb_is_ok(mb_jh7110_dvfs_select(750000U, 1500000U, true, 1040U, 1500000U, &dplan)) &&
              !dplan.blocked_1500mhz && dplan.granted_khz == 1500000U && dplan.voltage_first,
          "JH7110 allows 1500 MHz with confirmed 1.04 V PMIC");

    /* 5. OptiPlex 3060 Intel SATA-in-RAID & Z690 hybrid capacity */
    bool raid = false;
    check(mb_ahci_is_supported_pci(0x8086U, 0x282aU, 0x01U, 0x04U, 0x00U, &raid) && raid,
          "OptiPlex 3060 Intel SATA-in-RAID mode matched");
    check(mb_ahci_is_supported_pci(0x8086U, 0x2922U, 0x01U, 0x06U, 0x01U, &raid) && !raid,
          "Standard ICH9 AHCI matched");
    check(mb_x86_hybrid_capacity(0x40U) == 1024U && mb_x86_hybrid_capacity(0x20U) == 560U,
          "Z690 Alder Lake hybrid P/E capacity");
}

static void test_m11_dev_machine(void) {
    /* 1. NVIDIA Blackwell (GB203 RTX 5070 Ti) & Ada (AD104 RTX 4070) clean-room probe */
    enum mb_nv_part np = MB_NV_PART_UNKNOWN;
    check(mb_nv_match_pci(0x10deU, 0x2c05U, &np) && np == MB_NV_PART_GB203,
          "RTX 5070 Ti GB203 PCI match");
    check(mb_nv_match_pci(0x10deU, 0x2786U, &np) && np == MB_NV_PART_AD104,
          "RTX 4070 AD104 PCI match");
    check(!mb_nv_match_pci(0x1002U, 0x2c05U, nullptr), "reject non-NVIDIA vendor");

    mb_nv_chip_info_t gb = {}, ad = {};
    check(mb_is_ok(mb_nv_decode_boot42(0x1b310000U, &gb)) && gb.part == MB_NV_PART_GB203 &&
              gb.chip_id == 0x1b3U && gb.bar0_is_64bit && gb.bar1_slot == 2U &&
              gb.dma_mask_bits == 52U && gb.mmu_levels == 6U && gb.va_bits == 57U &&
              gb.gin_vectors == 512U && gb.uses_fsp_cot &&
              gb.pramin_win_off == MB_NV_REG_GB20X_PRAMIN_WIN,
          "Blackwell GB203 BOOT_42 decode");
    check(mb_is_ok(mb_nv_decode_boot42(0x19400000U, &ad)) && ad.part == MB_NV_PART_AD104 &&
              ad.chip_id == 0x194U && !ad.bar0_is_64bit && ad.bar1_slot == 1U &&
              ad.dma_mask_bits == 47U && ad.mmu_levels == 5U && ad.va_bits == 49U &&
              ad.gin_vectors == 256U && !ad.uses_fsp_cot,
          "Ada AD104 BOOT_42 decode");
    mb_nv_chip_info_t bad_nv = {};
    check(mb_is_err(mb_nv_decode_boot42(0xffffffffU, &bad_nv)), "reject invalid BOOT_42");

    uint64_t gb_pa[6] = { 0xd0000000ULL, 0ULL, 0x1000000000ULL, 0ULL, 0ULL, 0ULL };
    uint64_t gb_sz[6] = { 16ULL << 20, 0ULL, 16ULL << 30, 0ULL, 0ULL, 0ULL };
    bool no_io[6] = {};
    check(mb_is_ok(mb_nv_validate_bars(&gb, gb_pa, gb_sz, no_io)), "Blackwell 64b BAR0 + slot2 BAR1");
    gb_pa[1] = 0xdeadbeefULL; /* invalid non-zero slot 1 on 64-bit BAR0 */
    check(mb_is_err(mb_nv_validate_bars(&gb, gb_pa, gb_sz, no_io)),
          "Blackwell rejects occupied slot 1");
    uint64_t ad_pa[6] = { 0xd0000000ULL, 0x1000000000ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    uint64_t ad_sz[6] = { 16ULL << 20, 12ULL << 30, 0ULL, 0ULL, 0ULL, 0ULL };
    check(mb_is_ok(mb_nv_validate_bars(&ad, ad_pa, ad_sz, no_io)), "Ada 32b BAR0 + slot1 BAR1");
    check(mb_nv_fsp_boot_complete(0xffU) && !mb_nv_fsp_boot_complete(0xfeU) &&
              !mb_nv_fsp_boot_complete(0xffffffffU),
          "Blackwell FSP NV_THERM_I2CS_SCRATCH readiness");

    /* 2. Granite Ridge iGPU (1002:13c0) & Realtek Killer E3000 (10ec:3000) */
    enum mb_radeon_part rp = MB_RAD_PART_TAHITI;
    check(mb_radeon_match_pci(0x1002U, MB_RAD_PCI_DEV_GRANITE_RIDGE, &rp) &&
              rp == MB_RAD_PART_RAPHAEL,
          "Ryzen 7 9700X Granite Ridge 1002:13c0 matches Raphael RDNA2");
    check(mb_rge_is_supported_pci(0x10ecU, 0x3000U) && mb_rge_is_supported_pci(0x10ecU, 0x8127U),
          "Killer E3000 10ec:3000 and RTL8127 matched");
    check(mb_rge_decode_xid(0x3000U, (0x641U << 20), 0U) == MB_RGE_CHIP_8125B &&
              mb_rge_decode_xid(0x8125U, (0x688U << 20), 0U) == MB_RGE_CHIP_8125D_R1 &&
              mb_rge_decode_xid(0x8126U, (0x64aU << 20), 0U) == MB_RGE_CHIP_8126A &&
              mb_rge_decode_xid(0x8125U, (0x7c8U << 20), 0U) == MB_RGE_CHIP_9151AS,
          "Realtek TXCFG XID chip identification");

    /* 3. ITE IT8689E & IT87952E Super I/O EC monitor */
    uint8_t kpri[4] = {}, ksec[4] = {};
    mb_it87_entry_key(MB_IT87_PORT_PRI, kpri);
    mb_it87_entry_key(MB_IT87_PORT_SEC, ksec);
    check(kpri[3] == 0x55U && ksec[3] == 0xaaU, "ITE 0x2E/0x4E entry keys");

    mb_it87_state_t s86 = {}, s95 = {};
    check(mb_is_ok(mb_it87_init_from_probe(MB_IT87_PORT_PRI, MB_IT87_CHIP_8689E, 0x01U, true,
                                           0x0a43U, 0x06U, true, &s86)) &&
              s86.ec_base == 0x0a40U && s86.acpi_conflict && s86.pwm_readonly &&
              mb_it87_should_send_exit(&s86),
          "IT8689E init, 8B alignment, ACPI RO, exit permitted");
    check(mb_is_ok(mb_it87_init_from_probe(MB_IT87_PORT_SEC, MB_IT87_CHIP_87952E, 0x02U, true,
                                           0x0a60U, 0x00U, false, &s95)) &&
              s95.always_in_cfg && !mb_it87_should_send_exit(&s95),
          "IT87952E NEVER sends exit command");

    uint8_t f3_dis = 0xffU, f3_rest = 0U;
    check(mb_it87_smbus_enter(&s86, &f3_dis) && (f3_dis & 0x06U) == 0U && s86.smbus_suspended,
          "IT8689E SMBus interlock enter clears bits 1:2");
    check(mb_it87_smbus_leave(&s86, &f3_rest) && f3_rest == 0x06U && !s86.smbus_suspended,
          "IT8689E SMBus interlock leave restores saved 0xF3");

    mb_it87_pinmux_regs_t pm = {
        .r26 = 0x30U, .r29 = 0x80U, .ec_0b = 0x08U, .ec_0c = 0x34U, .ec_13 = 0x70U, .ec_14 = 0x00U
    };
    mb_it87_apply_pinmux(&s95, &pm);
    check(s95.pwm_readonly, "PWM polarity 0x14 & 0x87 == 0 forces monitoring-only");
    check(mb_it87_decode_voltage_mv(&s86, 0U, 100U) == 1200U &&
              mb_it87_decode_voltage_mv(&s86, 9U, 138U) == 3312U,
          "IT8689E 12 mV ADC and doubled internal AVCC3");
    check(mb_it87_temp_source(&s95, 1U, 0x40U, 0U, 0x40U, 0U) == MB_IT87_TSRC_AMD_SBTSI,
          "IT87952E AMD SB-TSI digital temp source");
    uint32_t rpm = 0U;
    check(mb_is_ok(mb_it87_decode_fan_rpm(450U, &rpm)) && rpm == 1500U &&
              mb_is_ok(mb_it87_decode_fan_rpm(0xffffU, &rpm)) && rpm == 0U &&
              mb_it87_decode_fan_rpm(0U, &rpm).code == MB_ERANGE.code,
          "ITE 16-bit fan tachometer RPM decode");
    check(mb_is_ok(mb_it87_validate_auto_curve(30, 45, 75, 0U)) &&
              mb_is_err(mb_it87_validate_auto_curve(50, 45, 75, 0U)) &&
              mb_is_err(mb_it87_validate_auto_curve(30, 45, 75, 3U)),
          "ITE automatic fan curve monotonic & source check");

    /* 4. Separate-test-disk internal host RO protection policy & latch */
    char rd[32] = {};
    mb_dev_extract_root_disk("ufs:da0p2", rd, sizeof(rd));
    check(strcmp(rd, "da0") == 0, "extract root disk da0");
    check(mb_dev_disk_is_protected(true, "nda0", rd) &&
              mb_dev_disk_is_protected(true, "ada0", rd) &&
              !mb_dev_disk_is_protected(true, "da0", rd),
          "USB test root protects all internal nda/ada host drives");
    mb_dev_extract_root_disk("ufs:nda1p2", rd, sizeof(rd));
    check(strcmp(rd, "nda1") == 0 && mb_dev_disk_is_protected(true, "nda0", rd) &&
              !mb_dev_disk_is_protected(true, "nda1", rd),
          "Separate NVMe test disk protects host nda0 while allowing nda1 RW");

    mb_dev_ro_latch_t latch = {};
    mb_dev_ro_latch_init(&latch, false);
    check(mb_is_ok(mb_dev_ro_latch_try_write(&latch)), "unprotected disk allows write");
    mb_dev_ro_latch_protect(&latch);
    bool child_ro = false;
    mb_dev_ro_latch_retaste(&latch, &child_ro);
    check(child_ro && mb_dev_ro_latch_try_write(&latch).code == MB_EROFS.code,
          "latched disk rejects writes with EROFS and preserves RO on re-taste");
}

static void test_g6_adreno_and_mdss(void) {
    /* 1. ACPI \_SB.GPU0 non-overlapping resource split & GMU offsets */
    mb_adreno_acpi_layout_t acpi = {};
    mb_adreno_resolve_acpi_layout(&acpi);
    check(acpi.gfx3d_base == 0x03d00000ULL && acpi.gmu_base == 0x03d6a000ULL &&
              acpi.gmu_base + acpi.gmu_size == acpi.rscc_base &&
              acpi.rscc_base + acpi.rscc_size == acpi.gpucc_base &&
              acpi.gsiv_rbbm == 332U && acpi.gsiv_gmu_hfi == 336U && acpi.gsiv_gmu_ao == 337U,
          "Adreno 690 ACPI non-overlapping layout & GSIVs");
    check(mb_adreno_gmu_byte_offset(0x1f800U) == 0x14000U &&
              mb_adreno_gmu_byte_offset(0x23b13U) == 0x24c4cU,
          "GMU dword-to-byte offset conversion");

    /* 2. Lucid 5LPE PLL & RPMh ARC vote math */
    uint64_t pll1_even = mb_adreno_lucid_pll_hz(52U, 0x1555U, true);
    check(pll1_even >= 499900000ULL && pll1_even <= 500100000ULL,
          "GPUCC Lucid 5LPE PLL1 500 MHz even output");
    static const uint16_t k_pri[4] = { 0U, 64U, 128U, 256U };
    static const uint16_t k_sec[4] = { 0U, 128U, 256U, 384U };
    uint32_t vote = mb_adreno_arc_vote(128U, k_pri, 4U, k_sec, 4U);
    check((vote >> 16) == 128U && ((vote >> 8) & 0xffU) == 1U && (vote & 0xffU) == 2U,
          "GMU RPMh ARC vote encoding");

    /* 3. GMU block firmware parser + HFI v2 4-dword 0xfafafafa padding */
    uint8_t fake_gmu_fw[64] = {};
    /* Block 0: 16 bytes into ITCM 0x00000000 */
    fake_gmu_fw[4] = 16U;
    /* Block 1: 16 bytes into DTCM 0x10007fe0 containing fw_version = 0x20020001 */
    uint32_t dtcm_addr = 0x10007fe0U;
    memcpy(fake_gmu_fw + 32U, &dtcm_addr, 4U);
    uint32_t dtcm_sz = 16U;
    memcpy(fake_gmu_fw + 36U, &dtcm_sz, 4U);
    uint32_t fw_ver = 0x20020001U;
    memcpy(fake_gmu_fw + 48U, &fw_ver, 4U);
    mb_gmu_fw_summary_t gsum = {};
    check(mb_is_ok(mb_adreno_parse_gmu_fw(fake_gmu_fw, sizeof(fake_gmu_fw), &gsum)) &&
              gsum.total_blocks == 2U && gsum.itcm_bytes == 16U && gsum.dtcm_bytes == 16U &&
              gsum.fw_version == 0x20020001U,
          "a660_gmu.bin block parser");

    uint32_t hring[64] = {};
    uint32_t hw = 0U, hr = 0U;
    uint32_t msg[3] = { mb_adreno_hfi_header(MB_HFI_MSG_PREPARE_SLUMBER, 3U, 0U, 7U), 0U, 0U };
    check(mb_is_ok(mb_adreno_hfi_ring_push(hring, 64U, &hw, hr, msg, 3U)) && hw == 4U &&
              hring[3] == MB_HFI_PAD_MAGIC,
          "HFI v2 push pads 3-dword msg to 4-dword boundary with 0xfafafafa");
    uint32_t popped[8] = {};
    uint32_t pop_n = 0U;
    check(mb_is_ok(mb_adreno_hfi_ring_pop(hring, 64U, &hr, hw, popped, 8U, &pop_n)) &&
              pop_n == 3U && hr == 4U && popped[0] == msg[0],
          "HFI v2 pop aligns consumer index to 4-dword boundary");

    /* 4. PM4 odd-parity packets, privilege validator & preemption records */
    uint32_t sec_hdr = mb_adreno_pkt7(MB_PM4_CP_SET_SECURE_MODE, 1U);
    check(sec_hdr == MB_ADRENO_PKT7_SET_SECURE_MODE_HDR && mb_adreno_pkt_verify_parity(sec_hdr),
          "PKT7(CP_SET_SECURE_MODE, 1) exact bit pattern 0x70668001");
    uint32_t good_ib[2] = { mb_adreno_pkt7(MB_PM4_CP_NOP, 1U), 0x1234U };
    uint32_t priv_ib[2] = { sec_hdr, 0U };
    check(mb_is_ok(mb_adreno_validate_pm4_ib(good_ib, 2U)) &&
              mb_adreno_validate_pm4_ib(priv_ib, 2U).code == MB_EPERM.code,
          "PM4 IB validator allows NOP and rejects privileged opcodes");

    /* 5. SC8280XP MDSS v8.1, widebus INTF timing, DISP_CC M/N/D, DP AUX/TU & QMP V5 */
    check(mb_mdss_ubwc_static_reg(6U, true, 16U, true) == 0x103eU,
          "MDSS v8.1 UBWC 4.0 HBB=16 UBWC_STATIC == 0x103e");
    check(mb_mdss_validate_sspp_addr(MB_MDSS0_UEFI_FB_PA, 7680U).code == MB_OK.code &&
              mb_is_err(mb_mdss_validate_sspp_addr(0x100000000ULL, 7680U)),
          "MDSS SSPP enforces 32-bit <4 GiB address constraint");

    mb_mdss_mode_t m1080 = {
        .hdisplay = 1920U, .hsync_start = 2008U, .hsync_end = 2052U, .htotal = 2200U,
        .vdisplay = 1080U, .vsync_start = 1084U, .vsync_end = 1089U, .vtotal = 1125U,
        .pclk_khz = 148500U, .bpc = 8U,
    };
    mb_mdss_intf_timing_t itim = {};
    check(mb_is_ok(mb_mdss_calc_intf_timing(&m1080, true, &itim)) && !itim.dual_lm &&
              (itim.hsync_ctl >> 16) == 1100U && itim.config2 == 0x11U,
          "MDSS widebus 1080p60 INTF timing (htotal>>1 = 1100)");

    mb_dispcc_mnd_t mnd = {};
    check(mb_is_ok(mb_dispcc_calc_pixel_mnd(148500U, MB_DP_RATE_HBR3, true, &mnd)) &&
              mnd.m == 11U && mnd.n == 200U && mnd.reg_n == 0xff42U && mnd.reg_d == 0xff37U,
          "DISP_CC 1080p60 HBR3 widebus M=11 N=200 (0xff42/0xff37)");

    uint8_t aux_hdr[4] = {};
    uint32_t aux_tc = 0U;
    check(mb_is_ok(mb_mdss_dp_pack_aux_hdr(0x9U, 0x00202U, 6U, aux_hdr, &aux_tc)) &&
              aux_hdr[0] == 0x90U && aux_hdr[1] == 0x02U && aux_hdr[2] == 0x02U &&
              aux_hdr[3] == 5U && aux_tc == 0x203U,
          "DP Native AUX read header packing");

    mb_dp_tu_cfg_t tu = {};
    check(mb_is_ok(mb_mdss_dp_calc_tu(&m1080, MB_DP_RATE_HBR3, 4U, true, &tu)) &&
              tu.tu_size >= 32U && tu.tu_size <= 64U && tu.valid_boundary_link >= 4U &&
              tu.nvid == 0x8000U && tu.mvid > 0U,
          "DP Transfer Unit & MVID/NVID calculation for 1080p60 HBR3 4-lane");

    mb_qmp_v5_cfg_t qmp = {};
    check(mb_is_ok(mb_mdss_qmp_v5_configure(MB_TYPEC_USB3_DP_2LANE, false, MB_DP_RATE_HBR3, 0U,
                                            0U, &qmp)) &&
              qmp.dp_com_phy_mode == 3U && qmp.dp_com_typec_ctrl == 2U && qmp.dp_phy_mode == 0x5cU &&
              qmp.dp_phy_pd_ctl == 0x75U && qmp.tx_drv_lvl == 0x22U &&
              qmp.tx_emp_post1_lvl == 0x20U,
          "QMP V5 Type-C concurrent USB3+2-lane DP normal orientation");

    /* 6. End-to-end Adreno 690 + MDSS v8.1 simulator */
    mb_adreno_sim_t *sim = (mb_adreno_sim_t *)calloc(1U, sizeof(mb_adreno_sim_t));
    check(sim != nullptr, "alloc adreno sim");
    mb_adreno_sim_init(sim);
    check(mb_is_ok(mb_adreno_sim_boot(sim, fake_gmu_fw, sizeof(fake_gmu_fw))) &&
              !sim->secure_mode && sim->zap_authenticated && sim->hwcg_programmed == 50U &&
              sim->protect_programmed == 35U,
          "Adreno 690 sim cold boot + HFI v2 + 50 HWCG + 35 CP_PROTECT + Zap PAS 13");
    sim->inject_fence_drop_once = true;
    uint32_t fseq = 0U;
    check(mb_is_ok(mb_adreno_sim_submit(sim, 1U, good_ib, 2U, &fseq)) && fseq == 1U &&
              sim->gmu_ahb_fence_drops == 1U && sim->rings[1].preempt_switches == 1U,
          "Adreno 690 sim fenced WPTR retry + Ring 1 preemption");
    check(mb_is_ok(mb_adreno_sim_smmu_map(sim, MB_ADRENO_A690_VA_START, 0x80000000ULL, 4096ULL,
                                          true, true)),
          "SMMUv2 CB0 map RO");
    uint64_t tpa = 0ULL;
    check(mb_is_ok(mb_adreno_sim_smmu_translate(sim, MB_ADRENO_A690_VA_START, false, &tpa)) &&
              tpa == 0x80000000ULL &&
              mb_adreno_sim_smmu_translate(sim, MB_ADRENO_A690_VA_START, true, &tpa).code ==
                  MB_EACCES.code,
          "SMMUv2 CB0 enforces GPU_READONLY permission");
    check(mb_is_ok(mb_adreno_sim_recover_hang(sim)) && sim->total_faults == 1U &&
              mb_is_ok(mb_adreno_sim_slumber(sim)) && sim->suspends == 1U,
          "Adreno 690 sim hang recovery & GMU slumber");
    free(sim);
}

static void test_g7_nvidia_nova(void) {
    /* 1. BOOT_0 pre-Fermi guard + BOOT_42 AD104 (RTX 4070) & GB203 (RTX 5070 Ti) */
    mb_nova_chip_info_t ad = {}, gb = {}, bad = {};
    check(mb_is_err(mb_nova_identify(0x05000000U, 0x19400000U, &bad)),
          "Nova rejects pre-Fermi NV50 without trusting BOOT_42");
    check(mb_is_ok(mb_nova_identify(0x174000a1U, 0x1940a100U, &ad)) &&
              ad.arch == MB_NOVA_ARCH_ADA && ad.chipid == MB_NOVA_CHIP_AD104 &&
              !ad.bar0_is_64bit && ad.bar1_slot == 1U && ad.dma_bits == 47U &&
              ad.cfg_mirror_base == 0x088000U && ad.pramin_win_reg == 0x001700U &&
              ad.gin_leaves == 8U && ad.gin_subtree_mask == 0x0fU &&
              ad.mmu_ver == MB_NOVA_MMU_V2 && !ad.uses_fsp,
          "Nova AD104 (RTX 4070) identity & platform matrix");
    check(mb_is_ok(mb_nova_identify(0x173000a1U, 0x1b30a100U, &gb)) &&
              gb.arch == MB_NOVA_ARCH_BLACKWELL_GB20X && gb.chipid == MB_NOVA_CHIP_GB203 &&
              gb.bar0_is_64bit && gb.bar1_slot == 2U && gb.dma_bits == 52U &&
              gb.cfg_mirror_base == 0x092000U && gb.pramin_win_reg == 0x10fd40U &&
              gb.gin_leaves == 16U && gb.gin_subtree_mask == 0xffU &&
              gb.mmu_ver == MB_NOVA_MMU_V3 && gb.uses_fsp,
          "Nova GB203 (RTX 5070 Ti) identity & platform matrix");

    /* 2. sysmembar AD104 (>>8) vs GB203 (unshifted 52-bit) */
    uint32_t hi = 0U, lo = 0U;
    uint64_t pa47 = 0x0000456789abc000ULL;
    check(mb_is_ok(mb_nova_encode_sysmembar(MB_NOVA_ARCH_ADA, pa47, &hi, &lo)) &&
              mb_nova_decode_sysmembar(MB_NOVA_ARCH_ADA, hi, lo) == pa47,
          "AD104 NISO sysmembar >>8 round-trip");
    uint64_t pa52 = 0x000abcde12345000ULL;
    check(mb_is_err(mb_nova_encode_sysmembar(MB_NOVA_ARCH_ADA, pa52, &hi, &lo)) &&
              mb_is_ok(mb_nova_encode_sysmembar(MB_NOVA_ARCH_BLACKWELL_GB20X, pa52, &hi, &lo)) &&
              mb_nova_decode_sysmembar(MB_NOVA_ARCH_BLACKWELL_GB20X, hi, lo) == pa52,
          "GB203 FBHUB0 unshifted 52-bit sysmembar round-trip");

    /* 3. LIBOS3 WPR2 heap sizing (128 MiB AD104, 134 MiB GB203) & measured bound check */
    check(mb_nova_calc_wpr2_heap_size(MB_NOVA_ARCH_ADA, 12ULL << 30, false) == 0x08000000ULL &&
              mb_nova_calc_wpr2_heap_size(MB_NOVA_ARCH_BLACKWELL_GB20X, 16ULL << 30, false) ==
                  0x08600000ULL,
          "LIBOS3 WPR2 heap: 128 MiB (12 GiB AD104) and 134 MiB (16 GiB GB203)");
    mb_nova_fb_layout_t fba = {}, fbg = {};
    check(mb_is_ok(mb_nova_calc_fb_layout(&ad, 12ULL << 30, 0x02000000ULL, 0x40000ULL, false, 0U,
                                          &fba)) &&
              fba.offsets_computed && fba.frts_size == 0x100000ULL &&
              fba.non_wpr_heap_size == 0x100000ULL,
          "AD104 downward VRAM carveout layout");
    check(mb_is_ok(mb_nova_calc_fb_layout(&gb, 16ULL << 30, 0x02000000ULL, 0x40000ULL, false, 0U,
                                          &fbg)) &&
              !fbg.offsets_computed && fbg.non_wpr_heap_size == 0x220000ULL &&
              fbg.pmu_reserved_size == 0x1820000U,
          "GB203 size-only WPR2 layout");
    /* Spec 01 §5.3 measured RTX 4070 values: frts 0x2ff800000..0x2ff900000 -> hi=0x2ff8e0000 */
    uint32_t m_lo = (uint32_t)((0x2ff800000ULL >> 12) << 4);
    uint32_t m_hi = (uint32_t)((0x2ff8e0000ULL >> 12) << 4);
    check(mb_nova_check_wpr2_bounds(m_lo, m_hi, 0x2ff800000ULL, 0x2ff900000ULL),
          "WPR2 bound check accepts measured hi_val<<12 + 0x20000 == frts.end");

    /* 4. Fuse version fls, NVFW TLV parser, Radix-3 counts, FSP COT v2 & PRC */
    check(mb_nova_fuse_version_from_mask(0U) == 0U &&
              mb_nova_fuse_version_from_mask(0x0007U) == 3U &&
              mb_nova_fuse_version_from_mask(0x8000U) == 16U,
          "FPF fuse bitmask fls conversion");

    uint8_t tlv[64] = {};
    memcpy(tlv + 0U, "NVFW", 4U);
    memcpy(tlv + 4U, "VERS", 4U);
    tlv[8] = 7U; /* "570.144" padded to 8 */
    memcpy(tlv + 12U, "570.144", 7U);
    memcpy(tlv + 20U, "APPV", 4U);
    tlv[24] = 4U;
    uint32_t appv = 0x57014400U;
    memcpy(tlv + 28U, &appv, 4U);
    mb_nova_tlv_info_t ti = {};
    check(mb_is_ok(mb_nova_parse_tlv(tlv, 32U, &ti)) && ti.has_vers &&
              strcmp(ti.vers, "570.144") == 0 && ti.app_version == 0x57014400U,
          "NVFW .tlv container parser");

    uint32_t dp = 0U, l2 = 0U, l1 = 0U;
    check(mb_is_ok(mb_nova_build_radix3_counts(32U * 1024U * 1024U, &dp, &l2, &l1)) &&
              dp == 8192U && l2 == 16U && l1 == 1U,
          "Radix-3 3-level page counts for 32 MiB GSP image");

    uint8_t h48[48] = { 0xaaU }, pk384[384] = { 0xbbU }, sg384[384] = { 0xccU };
    uint8_t cot[MB_NOVA_COT_PACKET_SIZE] = {};
    check(mb_is_ok(mb_nova_build_fsp_cot_v2(0x10000000ULL, 0x100000ULL, 0x100000U, h48, pk384,
                                            sg384, 0x20000000ULL, cot)) &&
              cot[8] == 2U && cot[9] == 0U && cot[10] == 0x5cU && cot[11] == 0x03U,
          "FSP NVDM_PAYLOAD_COT v2 868-byte builder");
    uint8_t fsp_ok[24] = {};
    uint32_t mctp = MB_NOVA_MCTP_SINGLE, nvdm = MB_NOVA_NVDM_FSP_RESP, ctype = 0x13U;
    memcpy(fsp_ok + 0U, &mctp, 4U);
    memcpy(fsp_ok + 4U, &nvdm, 4U);
    memcpy(fsp_ok + 12U, &ctype, 4U);
    fsp_ok[20] = 1U; /* vGPU enabled */
    bool vgpu = false;
    check(mb_is_ok(mb_nova_parse_fsp_prc_vgpu(fsp_ok, sizeof(fsp_ok), &vgpu)) && vgpu,
          "FSP PRC vGPU response parser");

    /* 5. GSP 129-page queue XOR checksum, RPC framing & CPU Sequencer */
    uint8_t rpc_buf[128] = {};
    uint8_t pay[8] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
    size_t rtot = 0U;
    uint32_t relems = 0U, rfn = 0U, rlen = 0U;
    check(mb_is_ok(mb_nova_gsp_pack_msg(1U, MB_NOVA_RPC_FN_UNLOADING_GUEST_DRIVER, pay, 8U,
                                        rpc_buf, sizeof(rpc_buf), &rtot, &relems)) &&
              relems == 1U &&
              mb_is_ok(mb_nova_gsp_verify_msg(rpc_buf, rtot, &rfn, &rlen)) &&
              rfn == MB_NOVA_RPC_FN_UNLOADING_GUEST_DRIVER && rlen == 40U,
          "GSP RPC 80-byte header + rotl64 XOR checksum round-trip");
    rpc_buf[80] ^= 0x01U;
    check(mb_nova_gsp_verify_msg(rpc_buf, rtot, &rfn, &rlen).code == MB_EIO.code,
          "GSP RPC corrupted byte caught by XOR checksum");
    check(mb_nova_gsp_writable_slots(0U, 0U) == 62U && mb_nova_gsp_readable_slots(60U, 2U) == 5U,
          "GSP 63-slot ring space accounting with 1 empty sentinel");

    uint32_t seq_words[7] = {
        MB_NOVA_SEQ_OP_REG_WRITE, 0x110040U, 0x1234U,
        MB_NOVA_SEQ_OP_DELAY_US,  100U,
        MB_NOVA_SEQ_OP_CORE_RESET,
        MB_NOVA_SEQ_OP_CORE_RESUME,
    };
    mb_nova_seq_report_t srep = {};
    check(mb_is_ok(mb_nova_exec_cpu_sequencer((const uint8_t *)seq_words, sizeof(seq_words), 4U,
                                              &srep)) &&
              srep.ops_executed == 4U && srep.reg_writes == 1U && srep.delays_us == 100U &&
              srep.core_reset_seen && srep.core_resume_seen,
          "AD104 CPU Sequencer bytecode execution");

    /* 6. MMU v2 & v3 descriptors + Dual-generation AD104 & GB203 full simulator */
    check(mb_nova_mmu_v2_pde(0ULL, false) == 1ULL &&
              (mb_nova_mmu_v2_pte(0x00100000ULL, false, true) & (1ULL << 6)) != 0ULL,
          "MMU v2 inverted-valid PDE & read-only PTE");
    check(((mb_nova_mmu_v3_pte(0x00200000ULL, false, true, true) >> 3) & 0x1fULL) == 0x08ULL &&
              ((mb_nova_mmu_v3_pte(0x00200000ULL, true, false, true) >> 3) & 0x1fULL) == 0x0dULL,
          "MMU v3 standard PCF values (VRAM RW 0x08, Sysmem Coherent RO 0x0d)");

    mb_nova_sim_t *nsim = (mb_nova_sim_t *)calloc(1U, sizeof(mb_nova_sim_t));
    check(nsim != nullptr, "alloc nova sim");
    for (int gen = 0; gen < 2; gen++) {
        enum mb_nova_chipid cid = (gen == 0) ? MB_NOVA_CHIP_AD104 : MB_NOVA_CHIP_GB203;
        mb_nova_sim_init(nsim, cid);
        check(mb_is_ok(mb_nova_sim_boot(nsim)) && nsim->boot_state == MB_NOVA_BOOT_ONLINE &&
                  nsim->gin_doorbell_count == 2U,
              "Nova sim full boot + GIN doorbell self-test");
        uint64_t va = 0ULL, pa = 0ULL;
        check(mb_is_ok(mb_nova_sim_bar1_map_vram(nsim, 4U, true, &va, &pa)) &&
                  nsim->vram_pages_allocated == 4U && nsim->tlb_flushes == 1U &&
                  mb_is_ok(mb_nova_sim_bar1_unmap(nsim, va, 4U)) &&
                  nsim->vram_pages_allocated == 0U && nsim->tlb_flushes == 2U,
              "Nova sim BAR1 map/unmap + PRAMIN flush + TLB invalidation");
        check(mb_is_ok(mb_nova_sim_gsp_isr(nsim, false)) && nsim->gin_gsp_irqs == 1U,
              "Nova sim GSP SWGEN0 ISR handling");
        check(mb_nova_sim_gsp_isr(nsim, true).code == MB_EIO.code &&
                  nsim->gin_vec155_disabled_on_fault &&
                  (nsim->gin_leaf_en[4] & (1U << 27)) == 0U,
              "Nova sim persistent Falcon fault disables vector 155 without retrigger storm");
        check(mb_is_ok(mb_nova_sim_unload(nsim)) && nsim->boot_state == MB_NOVA_BOOT_UNLOADED &&
                  nsim->sysmembar_pa == 0ULL && nsim->gsp_riscv_halted,
              "Nova sim clean unload & sysmembar teardown");
    }
    free(nsim);
}

static void test_z1_zfs_read(void) {
    /* 1. XDR nvlist encode/decode round-trip (nested nvlist + nvlist_array + truncation). */
    uint8_t child_buf[256];
    mb_nvl_enc_t ce = {};
    mb_nvl_enc_init(&ce, (mb_mut_span_t){ child_buf, sizeof(child_buf) }, false, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_string(&ce, "type", "disk");
    mb_nvl_enc_add_u64(&ce, "guid", 0x1122334455667788ULL);
    size_t child_len = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&ce, &child_len)), "encode child nvlist");

    uint8_t tree_buf[512];
    mb_nvl_enc_t te = {};
    mb_nvl_enc_init(&te, (mb_mut_span_t){ tree_buf, sizeof(tree_buf) }, false, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_string(&te, "type", "mirror");
    mb_nvl_enc_add_u64(&te, "id", 0ULL);
    mb_nvl_enc_add_u64(&te, "ashift", 12ULL);
    mb_nvl_enc_add_u64(&te, "asize", 128ULL * 1024ULL * 1024ULL);
    mb_span_t kids[1] = { { child_buf, child_len } };
    mb_nvl_enc_add_nvlist_array(&te, "children", kids, 1U);
    size_t tree_len = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&te, &tree_len)), "encode vdev_tree nvlist");

    uint8_t feat_buf[256];
    mb_nvl_enc_t fe = {};
    mb_nvl_enc_init(&fe, (mb_mut_span_t){ feat_buf, sizeof(feat_buf) }, false, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_bool(&fe, "com.delphix:hole_birth");
    mb_nvl_enc_add_bool(&fe, "com.delphix:embedded_data");
    mb_nvl_enc_add_bool(&fe, "org.freebsd:zstd_compress");
    mb_nvl_enc_add_bool(&fe, "org.openzfs:blake3");
    size_t feat_len = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&fe, &feat_len)), "encode features_for_read");

    uint8_t root_buf[1024];
    mb_nvl_enc_t re = {};
    mb_nvl_enc_init(&re, (mb_mut_span_t){ root_buf, sizeof(root_buf) }, true, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_u64(&re, "version", MB_ZFS_SPA_VERSION_5000);
    mb_nvl_enc_add_u64(&re, "state", MB_ZFS_POOL_STATE_ACTIVE);
    mb_nvl_enc_add_u64(&re, "txg", 42ULL);
    mb_nvl_enc_add_u64(&re, "pool_guid", 0xaaaa111122223333ULL);
    mb_nvl_enc_add_u64(&re, "top_guid", 0xbbbb111122223333ULL);
    mb_nvl_enc_add_u64(&re, "guid", 0x1122334455667788ULL);
    mb_nvl_enc_add_string(&re, "name", "zdesktop");
    mb_nvl_enc_add_nvlist_body(&re, "vdev_tree", (mb_span_t){ tree_buf, tree_len });
    mb_nvl_enc_add_nvlist_body(&re, "features_for_read", (mb_span_t){ feat_buf, feat_len });
    size_t root_len = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&re, &root_len)), "encode label root nvlist");

    mb_zfs_label_info_t linfo = {};
    check(mb_is_ok(mb_zfs_parse_label_nvlist((mb_span_t){ root_buf, root_len }, &linfo)) &&
              strcmp(linfo.pool_name, "zdesktop") == 0 && linfo.txg == 42ULL &&
              linfo.top_kind == 2U && linfo.ashift == 12ULL && linfo.n_children == 1U &&
              linfo.child_guids[0] == 0x1122334455667788ULL,
          "parse ZFS vdev label nvlist");

    /* Truncated nvlist must fail cleanly. */
    mb_nvl_view_t bad_v = {};
    check(mb_is_err(mb_nvl_open((mb_span_t){ root_buf, root_len - 12U }, &bad_v)),
          "reject truncated nvlist");

    /* Unknown active read feature must fail with MB_ENOTSUP. */
    uint8_t bad_feat[128];
    mb_nvl_enc_t bfe = {};
    mb_nvl_enc_init(&bfe, (mb_mut_span_t){ bad_feat, sizeof(bad_feat) }, false, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_bool(&bfe, "org.example:future_incompatible_feature");
    size_t bf_len = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&bfe, &bf_len)), "encode bad feat");
    uint8_t bad_root[512];
    mb_nvl_enc_t bre = {};
    mb_nvl_enc_init(&bre, (mb_mut_span_t){ bad_root, sizeof(bad_root) }, true, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_nvlist_body(&bre, "features_for_read", (mb_span_t){ bad_feat, bf_len });
    size_t br_len = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&bre, &br_len)), "encode bad root");
    mb_nvl_view_t brv = {};
    check(mb_is_ok(mb_nvl_open((mb_span_t){ bad_root, br_len }, &brv)) &&
              mb_zfs_check_label_features(&brv).code == MB_ENOTSUP.code,
          "reject unsupported features_for_read with ENOTSUP");

    /* 2. Checksums: SHA-256 ("abc"), BLAKE3 ("" & "abc"), Fletcher-4, zio_eck_t label. */
    uint8_t sha_abc[32];
    mb_zfs_sha256_raw((mb_span_t){ (const uint8_t *)"abc", 3U }, sha_abc);
    static const uint8_t k_sha256_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    };
    check(memcmp(sha_abc, k_sha256_abc, 32U) == 0, "SHA-256 FIPS test vector 'abc'");

    /* BLAKE3 official vector for empty input: af1349b9f5f9a1a6 a0404dea36dcc949 9bcb25c9adc112b7 cc9a93cae41f3262 */
    mb_zfs_cksum_t b3_empty = {};
    mb_zfs_blake3_cksum((mb_span_t){ (const uint8_t *)"", 0U }, nullptr, &b3_empty);
    check(b3_empty.word[0] == 0xa6a1f9f5b94913afULL && b3_empty.word[1] == 0x49c9dc36ea4d40a0ULL &&
              b3_empty.word[2] == 0xb712c1adc925cb9bULL && b3_empty.word[3] == 0x62321fe4ca939accULL,
          "BLAKE3 official empty vector");

    /* BLAKE3 multi-chunk (> 2048 B) keyed mode determinism + flip sensitivity. */
    uint8_t big[3072];
    for (size_t i = 0U; i < sizeof(big); i++) {
        big[i] = (uint8_t)(i * 37U + 11U);
    }
    uint8_t salt[32];
    for (size_t i = 0U; i < 32U; i++) {
        salt[i] = (uint8_t)(0xa0U + i);
    }
    mb_zfs_cksum_t b3_a = {}, b3_b = {};
    mb_zfs_blake3_cksum((mb_span_t){ big, sizeof(big) }, salt, &b3_a);
    big[2500] ^= 0x01U;
    mb_zfs_blake3_cksum((mb_span_t){ big, sizeof(big) }, salt, &b3_b);
    check(b3_a.word[0] != b3_b.word[0] || b3_a.word[3] != b3_b.word[3],
          "BLAKE3 multi-chunk keyed avalanche");

    /* Fletcher-4 sanity */
    uint8_t f4_in[16] = { 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0 };
    mb_zfs_cksum_t f4 = {};
    mb_zfs_fletcher4((mb_span_t){ f4_in, sizeof(f4_in) }, false, &f4);
    check(f4.word[0] == 10ULL && f4.word[1] == 20ULL && f4.word[2] == 35ULL && f4.word[3] == 56ULL,
          "Fletcher-4 exact sums");

    /* 3. Decompression: LZ4, ZLE, and ZSTD (raw + RLE frames). */
    /* LZ4: 4-byte BE csize=10, token=0x50 (5 lits "ABCDE", 0 extra match), then match off=1 len=5 -> "ABCDEEEEEE" */
    uint8_t lz4_src[12] = { 0, 0, 0, 8, 0x51, 'A', 'B', 'C', 'D', 'E', 1, 0 };
    uint8_t dec_out[16] = {};
    check(mb_is_ok(mb_zfs_decompress_lz4((mb_span_t){ lz4_src, sizeof(lz4_src) },
                                         (mb_mut_span_t){ dec_out, 10U })) &&
              memcmp(dec_out, "ABCDEEEEEE", 10U) == 0,
          "LZ4 block decompress");

    /* ZSTD RLE frame: 8-byte ZFS header (csize=10) + magic + FHD(single_seg=1,fcs=1B) + fcs=8 + RLE block(last=1,type=1,sz=8 -> (8<<3)|3=0x43) + byte 'Z' */
    uint8_t zstd_rle[18] = {
        0,    0,    0,    10,   0,    0,    0,    0,    /* ZFS ZSTD header */
        0x28, 0xb5, 0x2f, 0xfd, /* ZSTD magic */
        0x20, 0x08,             /* FHD: single_seg, 1B FCS = 8 */
        0x43, 0x00, 0x00, 'Z',  /* Last RLE block of 8 'Z's */
    };
    mb_zfs_zstd_ws_t *zws = (mb_zfs_zstd_ws_t *)calloc(1U, sizeof(mb_zfs_zstd_ws_t));
    check(zws != nullptr, "alloc zstd ws");
    memset(dec_out, 0, sizeof(dec_out));
    check(mb_is_ok(mb_zfs_decompress_zstd((mb_span_t){ zstd_rle, sizeof(zstd_rle) },
                                          (mb_mut_span_t){ dec_out, 8U }, zws)) &&
              memcmp(dec_out, "ZZZZZZZZ", 8U) == 0,
          "ZSTD RLE frame decompress");
    free(zws);

    /* 4. Embedded BP 112-byte payload unpack. */
    uint8_t raw_bp[128];
    memset(raw_bp, 0, sizeof(raw_bp));
    memcpy(raw_bp, "EMBEDDED_OK!", 12U);
    uint64_t eprop = 11ULL | (11ULL << 25) | ((uint64_t)MB_ZFS_COMP_OFF << 32) | (1ULL << 39) |
                     (1ULL << 63);
    for (size_t i = 0U; i < 8U; i++) {
        raw_bp[48U + i] = (uint8_t)((eprop >> (i * 8U)) & 0xffU);
    }
    mb_zfs_blkptr_t ebp = {};
    uint8_t eb_out[112] = {};
    size_t eb_len = 0U;
    check(mb_is_ok(mb_zfs_parse_blkptr((mb_span_t){ raw_bp, sizeof(raw_bp) }, &ebp)) &&
              ebp.embedded && ebp.lsize == 12U && ebp.psize == 12U &&
              mb_is_ok(mb_zfs_decode_embedded_bp(&ebp, eb_out, &eb_len)) && eb_len == 12U &&
              memcmp(eb_out, "EMBEDDED_OK!", 12U) == 0,
          "embedded blkptr decode");

    /* 5. MicroZAP lookup & iteration. */
    uint8_t mzap[256];
    memset(mzap, 0, sizeof(mzap));
    uint64_t zbt_m = MB_ZFS_ZBT_MICRO;
    memcpy(mzap, &zbt_m, 8U);
    uint64_t val_root = 34ULL;
    memcpy(mzap + 64U, &val_root, 8U);
    memcpy(mzap + 64U + 14U, "ROOT", 5U);
    uint64_t got_v = 0ULL;
    check(mb_is_ok(mb_zfs_mzap_lookup((mb_span_t){ mzap, sizeof(mzap) }, "ROOT", &got_v)) &&
              got_v == 34ULL,
          "MicroZAP lookup");
}

static void test_z2_zfs_write(void) {
    /* 1. Write feature eligibility check. */
    check(mb_zfs_feature_write_supported("org.illumos:lz4_compress", 24U),
          "Z2 write feature lz4 supported");
    check(mb_zfs_feature_write_supported("com.delphix:log_spacemap", 24U),
          "Z2 write feature log_spacemap supported");
    check(!mb_zfs_feature_write_supported("com.datto:encryption", 20U),
          "Z2 write rejects unsupported encryption");
    check(!mb_zfs_feature_write_supported("org.openzfs:fast_dedup", 22U),
          "Z2 write rejects unsupported fast_dedup");

    /* 2. LZ4 compress + decompress round-trip across >64 KiB repetitive payload. */
    static uint8_t lz4_src[70000];
    static uint8_t lz4_cmp[70000];
    static uint8_t lz4_dec[70000];
    static uint16_t lz4_ht[MB_ZFS_LZ4_HASH_ENTRIES];
    for (size_t i = 0U; i < sizeof(lz4_src); i++) {
        lz4_src[i] = (uint8_t)('A' + ((i / 7U + (i % 13U)) % 26U));
    }
    size_t clen = 0U;
    check(mb_is_ok(mb_zfs_compress_lz4((mb_span_t){ lz4_src, sizeof(lz4_src) },
                                       (mb_mut_span_t){ lz4_cmp, sizeof(lz4_cmp) }, lz4_ht,
                                       &clen)) &&
              clen > 4U && clen < sizeof(lz4_src) / 2U,
          "Z2 LZ4 compress >64 KiB");
    memset(lz4_dec, 0, sizeof(lz4_dec));
    check(mb_is_ok(mb_zfs_decompress_lz4((mb_span_t){ lz4_cmp, clen },
                                         (mb_mut_span_t){ lz4_dec, sizeof(lz4_dec) })) &&
              memcmp(lz4_src, lz4_dec, sizeof(lz4_src)) == 0,
          "Z2 LZ4 compress+decompress exact round-trip");

    /* 3. Extent range tree alloc/free/coalesce/split + histogram. */
    mb_zfs_extent_t segs[64];
    mb_zfs_range_tree_t rt = {};
    mb_zfs_rt_init(&rt, segs, 64U);
    check(mb_is_ok(mb_zfs_rt_add(&rt, 0ULL, 1024ULL * 4096ULL)) &&
              rt.total_space == 1024ULL * 4096ULL && rt.count == 1U,
          "Z2 range tree initial add");
    uint64_t a0 = 0ULL, a1 = 0ULL, a2 = 0ULL;
    check(mb_is_ok(mb_zfs_rt_alloc(&rt, 16384ULL, 4096ULL, &a0)) && a0 == 0ULL &&
              mb_is_ok(mb_zfs_rt_alloc(&rt, 8192ULL, 4096ULL, &a1)) && a1 == 16384ULL &&
              mb_is_ok(mb_zfs_rt_alloc(&rt, 4096ULL, 4096ULL, &a2)) && a2 == 24576ULL,
          "Z2 range tree aligned allocs");
    check(mb_is_ok(mb_zfs_rt_add(&rt, a0, 16384ULL)) && rt.count == 2U,
          "Z2 range tree free creates split segment");
    check(mb_is_ok(mb_zfs_rt_add(&rt, a1, 8192ULL)) && rt.count == 2U,
          "Z2 range tree free coalesces left");
    check(mb_is_ok(mb_zfs_rt_add(&rt, a2, 4096ULL)) && rt.count == 1U &&
              rt.total_space == 1024ULL * 4096ULL,
          "Z2 range tree full coalesce back to 1 segment");
    uint64_t hist[MB_ZFS_SM_HISTOGRAM_SIZE];
    mb_zfs_rt_histogram(&rt, 12U, hist);
    check(hist[10] == 1ULL, "Z2 range tree histogram 2^10 = 1024 blocks");

    /* 4. Space map v1 & v2 encode + replay round-trip. */
    uint8_t sm_v1[32] = {};
    uint64_t w_dbg = mb_zfs_sm_encode_debug(0U, 1U, 42ULL);
    uint64_t w_a = mb_zfs_sm_encode_v1(4ULL, 3ULL, false); /* alloc [16 KiB .. 28 KiB) */
    uint64_t w_f = mb_zfs_sm_encode_v1(5ULL, 1ULL, true);  /* free [20 KiB .. 24 KiB) */
    memcpy(sm_v1 + 0U, &w_dbg, 8U);
    memcpy(sm_v1 + 8U, &w_a, 8U);
    memcpy(sm_v1 + 16U, &w_f, 8U);
    check(mb_is_ok(mb_zfs_sm_replay((mb_span_t){ sm_v1, 24U }, 12U, 0ULL, 1024ULL * 4096ULL, 0U,
                                    false, &rt)) &&
              rt.total_space == 1022ULL * 4096ULL,
          "Z2 spacemap v1 replay exact net space");

    uint8_t sm_v2[40] = {};
    uint64_t v2_0 = 0ULL, v2_1 = 0ULL;
    mb_zfs_sm_encode_v2(0U, 40ULL, 8ULL, false, &v2_0, &v2_1); /* alloc 4 KiB at 20 KiB (512B units) */
    memcpy(sm_v2 + 0U, &w_dbg, 8U);
    memcpy(sm_v2 + 8U, &v2_0, 8U);
    memcpy(sm_v2 + 16U, &v2_1, 8U);
    check(mb_is_ok(mb_zfs_sm_replay((mb_span_t){ sm_v2, 24U }, 9U, 0ULL, 1024ULL * 4096ULL, 0U,
                                    true, &rt)) &&
              rt.total_space == 1021ULL * 4096ULL,
          "Z2 spacemap v2 replay exact net space");

    /* 5. blkptr, dnode, and uberblock + ECK encode/decode round-trip. */
    mb_zfs_blkptr_t bp_in = {};
    bp_in.dva[0] = (mb_zfs_dva_t){ .vdev = 0U, .asize = 4096U, .offset = 8192ULL, .valid = true };
    bp_in.lsize = 4096U;
    bp_in.psize = 4096U;
    bp_in.comp = MB_ZFS_COMP_OFF;
    bp_in.cksum_alg = MB_ZFS_CKSUM_FLETCHER_4;
    bp_in.obj_type = MB_ZFS_DMU_OT_OBJSET;
    bp_in.birth = 77ULL;
    bp_in.fill = 42ULL;
    bp_in.byteorder_le = true;
    bp_in.cksum = (mb_zfs_cksum_t){ .word = { 1ULL, 2ULL, 3ULL, 4ULL } };
    uint8_t bp_raw[128];
    mb_zfs_encode_blkptr(&bp_in, bp_raw);
    mb_zfs_blkptr_t bp_out = {};
    check(mb_is_ok(mb_zfs_parse_blkptr((mb_span_t){ bp_raw, sizeof(bp_raw) }, &bp_out)) &&
              bp_out.dva[0].offset == 8192ULL && bp_out.dva[0].asize == 4096U &&
              bp_out.lsize == 4096U && bp_out.birth == 77ULL && bp_out.fill == 42ULL &&
              bp_out.cksum.word[3] == 4ULL,
          "Z2 blkptr encode/decode round-trip");

    mb_zfs_uberblock_t ub_in = {
        .magic = MB_ZFS_UBERBLOCK_MAGIC,
        .version = MB_ZFS_SPA_VERSION_5000,
        .txg = 77ULL,
        .guid_sum = 0x123456789abcdef0ULL,
        .timestamp = 1700000000ULL,
        .rootbp = bp_in,
        .software_version = MB_ZFS_SPA_VERSION_5000,
    };
    uint8_t ub_slot[4096];
    check(mb_is_ok(mb_zfs_encode_uberblock(&ub_in, 131072ULL,
                                           (mb_mut_span_t){ ub_slot, sizeof(ub_slot) })) &&
              mb_zfs_verify_eck_label((mb_span_t){ ub_slot, sizeof(ub_slot) }, 131072ULL),
          "Z2 uberblock encode + ECK SHA-256 verification");
    mb_zfs_uberblock_t ub_out = {};
    check(mb_is_ok(mb_zfs_parse_uberblock((mb_span_t){ ub_slot, sizeof(ub_slot) }, &ub_out)) &&
              ub_out.txg == 77ULL && ub_out.rootbp.fill == 42ULL,
          "Z2 uberblock decode round-trip");

    /* 6. MicroZAP mutation -> FatZAP upgrade -> insert/remove/split round-trip. */
    uint8_t mz[512];
    mb_zfs_mzap_init((mb_mut_span_t){ mz, sizeof(mz) }, 0x11223344ULL);
    for (int i = 0; i < 7; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "file_%02d.txt", i);
        check(mb_is_ok(mb_zfs_mzap_set((mb_mut_span_t){ mz, sizeof(mz) }, nm, (uint64_t)(100 + i))),
              "Z2 mzap set");
    }
    check(mb_zfs_mzap_set((mb_mut_span_t){ mz, sizeof(mz) }, "overflow.txt", 999ULL).code ==
              MB_ENOSPC.code,
          "Z2 mzap full triggers ENOSPC for upgrade");

    static uint8_t fhdr[16384], fleaf0[16384], fleaf1[16384];
    check(mb_is_ok(mb_zfs_mzap_to_fzap((mb_span_t){ mz, sizeof(mz) },
                                       (mb_mut_span_t){ fhdr, sizeof(fhdr) },
                                       (mb_mut_span_t){ fleaf0, sizeof(fleaf0) })),
          "Z2 MicroZAP -> FatZAP upgrade");
    uint64_t h3 = mb_zfs_zap_hash(0x11223344ULL, "file_03.txt");
    uint64_t fv = 0ULL;
    check(mb_is_ok(mb_zfs_fzap_leaf_lookup((mb_span_t){ fleaf0, sizeof(fleaf0) }, h3, "file_03.txt",
                                           8U, 1U, &fv, nullptr)) &&
              fv == 103ULL,
          "Z2 FatZAP lookup after upgrade");
    check(mb_is_ok(mb_zfs_fzap_leaf_remove((mb_mut_span_t){ fleaf0, sizeof(fleaf0) }, h3,
                                           "file_03.txt")) &&
              mb_zfs_fzap_leaf_lookup((mb_span_t){ fleaf0, sizeof(fleaf0) }, h3, "file_03.txt", 8U,
                                      1U, &fv, nullptr)
                      .code == MB_ENOENT.code,
          "Z2 FatZAP remove");
    check(mb_is_ok(mb_zfs_fzap_leaf_split((mb_mut_span_t){ fleaf0, sizeof(fleaf0) },
                                          (mb_mut_span_t){ fleaf1, sizeof(fleaf1) })),
          "Z2 FatZAP leaf split");

    /* 7. SA packer + extractor exact round-trip. */
    uint64_t sa_reg[MB_ZFS_SA_COUNT];
    for (size_t i = 0U; i < MB_ZFS_SA_COUNT; i++) {
        sa_reg[i] = UINT64_MAX;
    }
    sa_reg[MB_ZFS_SA_MODE] = 0ULL | (8ULL << 24);
    sa_reg[MB_ZFS_SA_SIZE] = 1ULL | (8ULL << 24);
    sa_reg[MB_ZFS_SA_UID] = 2ULL | (8ULL << 24);
    sa_reg[MB_ZFS_SA_LINKS] = 3ULL | (8ULL << 24);
    sa_reg[MB_ZFS_SA_SYMLINK] = 4ULL | (0ULL << 24); /* variable length */
    uint16_t lay[5] = { 0U, 1U, 2U, 3U, 4U };
    mb_zfs_stat_t st_in = { .mode = 0120777ULL, .size = 9ULL, .uid = 1000ULL, .links = 1ULL };
    uint8_t sa_buf[128];
    uint16_t sa_len = 0U;
    check(mb_is_ok(mb_zfs_sa_pack(5U, lay, 5U, sa_reg, &st_in, 34ULL, 10ULL, "target.tx", 9U,
                                  (mb_mut_span_t){ sa_buf, sizeof(sa_buf) }, &sa_len)) &&
              sa_len > 0U,
          "Z2 SA pack");
    uint64_t got_uid = 0ULL;
    size_t ulen = sizeof(got_uid);
    char got_sym[32] = {};
    size_t slen = sizeof(got_sym);
    check(mb_is_ok(mb_zfs_sa_extract((mb_span_t){ sa_buf, sa_len }, lay, 5U, sa_reg, MB_ZFS_SA_UID,
                                     &got_uid, &ulen)) &&
              got_uid == 1000ULL &&
              mb_is_ok(mb_zfs_sa_extract((mb_span_t){ sa_buf, sa_len }, lay, 5U, sa_reg,
                                         MB_ZFS_SA_SYMLINK, got_sym, &slen)) &&
              slen == 9U && memcmp(got_sym, "target.tx", 9U) == 0,
          "Z2 SA extract round-trip");

    /* 8. Minimal in-pool ZIL chain append + ZILOG2 seal + verify + iterate + tamper detect. */
    uint8_t zblk[4096];
    mb_zfs_cksum_t zseed = { .word = { 0xdeadbeefULL, 54ULL, 1ULL, 0ULL } };
    mb_zfs_zil_chain_init((mb_mut_span_t){ zblk, sizeof(zblk) }, 1ULL);
    static const uint8_t zpay[17] = "Z2_ZIL_RECORD_OK";
    check(mb_is_ok(mb_zfs_zil_chain_append((mb_mut_span_t){ zblk, sizeof(zblk) },
                                           (uint64_t)MB_ZFS_TX_WRITE, 78ULL, 1ULL,
                                           (mb_span_t){ zpay, 16U })),
          "Z2 ZIL append record");
    mb_zfs_zil_chain_seal((mb_mut_span_t){ zblk, sizeof(zblk) }, &zseed);
    uint64_t zseq = 0ULL;
    check(mb_zfs_zil_chain_verify((mb_span_t){ zblk, sizeof(zblk) }, &zseed, &zseq, nullptr) &&
              zseq == 1ULL,
          "Z2 ZIL ZILOG2 verify passes");
    size_t zoff = 0U;
    mb_zfs_zil_rec_t zrec = {};
    bool zeof = false;
    check(mb_is_ok(mb_zfs_zil_chain_iter((mb_span_t){ zblk, sizeof(zblk) }, &zoff, &zrec, &zeof)) &&
              !zeof && zrec.txtype == (uint64_t)MB_ZFS_TX_WRITE && zrec.txg == 78ULL &&
              zrec.payload_len == 16U && memcmp(zrec.payload, zpay, 16U) == 0,
          "Z2 ZIL iterate record round-trip");
    zblk[200] ^= 0x01U;
    check(!mb_zfs_zil_chain_verify((mb_span_t){ zblk, sizeof(zblk) }, &zseed, nullptr, nullptr),
          "Z2 ZIL detects 1-bit corruption");
}

static void test_z3_zfs_control(void) {
    /* 1. NV_ENCODE_NATIVE (LP64 LE) round-trip: scalars, arrays, streaming nested sublists. */
    uint8_t nbuf[2048];
    mb_nvl_enc_t ne = {};
    mb_nvl_enc_init_native(&ne, (mb_mut_span_t){ nbuf, sizeof(nbuf) }, true, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_bool(&ne, "flag_present");
    mb_nvl_enc_add_bool_val(&ne, "is_active", true);
    mb_nvl_enc_add_i32(&ne, "err_code", -16);
    mb_nvl_enc_add_u32(&ne, "count", 7U);
    mb_nvl_enc_add_i64(&ne, "delta", -123456789LL);
    mb_nvl_enc_add_u64(&ne, "txg", 42ULL);
    static const uint64_t k_stats[3] = { 100ULL, 200ULL, 300ULL };
    mb_nvl_enc_add_u64_array(&ne, "vdev_stats", k_stats, 3U);
    mb_nvl_enc_add_string(&ne, "name", "zroot");
    static const uint8_t k_raw[4] = { 0xdeU, 0xadU, 0xbeU, 0xefU };
    mb_nvl_enc_add_bytes(&ne, "blob", (mb_span_t){ k_raw, sizeof(k_raw) });
    mb_nvl_enc_native_begin_sub(&ne, "vdev_tree");
    mb_nvl_enc_add_string(&ne, "type", "root");
    mb_nvl_enc_native_begin_array(&ne, "children", 2U);
    mb_nvl_enc_add_string(&ne, "type", "disk");
    mb_nvl_enc_add_u64(&ne, "id", 0ULL);
    mb_nvl_enc_native_end_sub(&ne);
    mb_nvl_enc_add_string(&ne, "type", "disk");
    mb_nvl_enc_add_u64(&ne, "id", 1ULL);
    mb_nvl_enc_native_end_sub(&ne);
    mb_nvl_enc_native_end_sub(&ne);
    size_t nlen = 0U;
    check(mb_is_ok(mb_nvl_enc_finish(&ne, &nlen)) && nlen > 64U,
          "Z3 NV_ENCODE_NATIVE streaming encode");
    check(nbuf[0] == MB_NVL_ENCODE_NATIVE && nbuf[1] == 1U, "Z3 NV_ENCODE_NATIVE LE header");

    mb_nvl_view_t nv = {};
    check(mb_is_ok(mb_nvl_open((mb_span_t){ nbuf, nlen }, &nv)) &&
              nv.encoding == MB_NVL_ENCODE_NATIVE,
          "Z3 NV_ENCODE_NATIVE open & recursive validate");
    bool bval = false;
    int32_t i32v = 0;
    uint32_t u32v = 0U;
    int64_t i64v = 0;
    uint64_t u64v = 0ULL;
    char sbuf[32] = {};
    mb_span_t bspan = {};
    check(mb_is_ok(mb_nvl_get_bool_val(&nv, "is_active", &bval)) && bval &&
              mb_is_ok(mb_nvl_get_i32(&nv, "err_code", &i32v)) && i32v == -16 &&
              mb_is_ok(mb_nvl_get_u32(&nv, "count", &u32v)) && u32v == 7U &&
              mb_is_ok(mb_nvl_get_i64(&nv, "delta", &i64v)) && i64v == -123456789LL &&
              mb_is_ok(mb_nvl_get_u64(&nv, "txg", &u64v)) && u64v == 42ULL &&
              mb_is_ok(mb_nvl_copy_string(&nv, "name", sbuf, sizeof(sbuf))) &&
              strcmp(sbuf, "zroot") == 0 &&
              mb_is_ok(mb_nvl_get_bytes(&nv, "blob", &bspan)) && bspan.len == 4U &&
              memcmp(bspan.ptr, k_raw, 4U) == 0,
          "Z3 NV_ENCODE_NATIVE scalar/string/bytes round-trip");

    mb_nvpair_view_t arr_pair = {};
    uint64_t elem1 = 0ULL;
    check(mb_is_ok(mb_nvl_find(&nv, "vdev_stats", &arr_pair)) && arr_pair.nelem == 3U &&
              mb_is_ok(mb_nvl_u64_array_elem(&arr_pair, 1U, &elem1)) && elem1 == 200ULL,
          "Z3 NV_ENCODE_NATIVE u64_array round-trip");

    mb_nvl_view_t vt = {};
    mb_nvpair_view_t ch = {};
    mb_nvl_view_t ch1 = {};
    uint64_t ch1_id = 0ULL;
    check(mb_is_ok(mb_nvl_get_nvlist(&nv, "vdev_tree", &vt)) &&
              mb_is_ok(mb_nvl_find(&vt, "children", &ch)) && ch.nelem == 2U &&
              mb_is_ok(mb_nvl_array_elem(&ch, 1U, &ch1)) &&
              mb_is_ok(mb_nvl_get_u64(&ch1, "id", &ch1_id)) && ch1_id == 1ULL,
          "Z3 NV_ENCODE_NATIVE nested nvlist & nvlist_array round-trip");

    /* Truncated native nvlist must be rejected. */
    mb_nvl_view_t bad_nv = {};
    check(mb_is_err(mb_nvl_open((mb_span_t){ nbuf, nlen - 8U }, &bad_nv)),
          "Z3 NV_ENCODE_NATIVE rejects truncated buffer");

    /* 2. L2 zpool create vdev label (single + mirror) & MOS config XDR round-trip. */
    uint8_t *lphys = (uint8_t *)calloc(1U, MB_ZFS_VDEV_PHYS_SIZE);
    check(lphys != nullptr, "alloc 112 KiB vdev label phys");
    mb_zfs_label_create_t lc = {
        .pool_guid = 0x1111222233334444ULL,
        .pool_state = MB_ZFS_POOL_STATE_ACTIVE,
        .txg = 1ULL,
        .vdev_children = 1ULL,
        .top_id = 0ULL,
        .top_guid = 0x5555666677778888ULL,
        .leaf_guid = 0x9999aaaabbbbccccULL,
        .ashift = 12ULL,
        .asize = 120ULL * 1024ULL * 1024ULL,
        .metaslab_array = 33ULL,
        .metaslab_shift = 21ULL,
        .vdev_zap_top = 34ULL,
        .vdev_zap_leaf = 35ULL,
        .dtl_obj = 36ULL,
        .top_kind = 2U,
        .n_mirror_leaves = 2U,
        .mirror_leaf_guids = { 0x9999aaaabbbbccccULL, 0xdddd000011112222ULL },
        .mirror_leaf_zaps = { 35ULL, 37ULL },
        .phys_offset = MB_ZFS_VDEV_PHYS_OFF,
    };
    snprintf(lc.pool_name, sizeof(lc.pool_name), "zroot");
    snprintf(lc.leaf_path, sizeof(lc.leaf_path), "/dev/vtbd1");
    snprintf(lc.mirror_leaf_paths[0], sizeof(lc.mirror_leaf_paths[0]), "/dev/vtbd1");
    snprintf(lc.mirror_leaf_paths[1], sizeof(lc.mirror_leaf_paths[1]), "/dev/vtbd2");
    check(mb_is_ok(mb_zfs_encode_vdev_label_phys(
              &lc, (mb_mut_span_t){ lphys, MB_ZFS_VDEV_PHYS_SIZE })) &&
              mb_zfs_verify_eck_label((mb_span_t){ lphys, MB_ZFS_VDEV_PHYS_SIZE },
                                      MB_ZFS_VDEV_PHYS_OFF),
          "Z3 encode mirror vdev label + ECK SHA-256");
    mb_zfs_label_info_t linfo = {};
    check(mb_is_ok(mb_zfs_parse_label_nvlist((mb_span_t){ lphys, MB_ZFS_VDEV_PHYS_SIZE }, &linfo)) &&
              strcmp(linfo.pool_name, "zroot") == 0 && linfo.top_kind == 2U &&
              linfo.n_children == 2U && linfo.child_guids[0] == 0x9999aaaabbbbccccULL &&
              linfo.child_guids[1] == 0xdddd000011112222ULL,
          "Z3 parse encoded mirror vdev label round-trip");

    static uint8_t mos_xdr[16384];
    size_t mos_len = 0U;
    check(mb_is_ok(mb_zfs_encode_mos_config_xdr(
              &lc, 1U, 32ULL, (mb_mut_span_t){ mos_xdr, sizeof(mos_xdr) }, &mos_len)) &&
              mos_len > 64U,
          "Z3 encode MOS config XDR");
    mb_nvl_view_t mos_v = {};
    uint64_t mos_ver = 0ULL;
    check(mb_is_ok(mb_nvl_open((mb_span_t){ mos_xdr, mos_len }, &mos_v)) &&
              mb_is_ok(mb_nvl_get_u64(&mos_v, "version", &mos_ver)) &&
              mos_ver == MB_ZFS_SPA_VERSION_5000,
          "Z3 parse MOS config XDR round-trip");
    free(lphys);

    /* 3. FatZAP byte-string & u64-array insert/lookup + bpobj_hdr encoder. */
    static uint8_t fz_leaf[16384];
    mb_zfs_fzap_init_leaf((mb_mut_span_t){ fz_leaf, sizeof(fz_leaf) }, 0ULL, 0U);
    uint64_t h_str = mb_zfs_zap_hash(0x12345678ULL, "mountpoint");
    uint64_t h_u64 = mb_zfs_zap_hash(0x12345678ULL, "hist_arr");
    static const uint8_t mp_val[] = "/mnt/zroot";
    static const uint64_t ha_val[2] = { 0xaaaa1111ULL, 0xbbbb2222ULL };
    check(mb_is_ok(mb_zfs_fzap_leaf_insert_bytes((mb_mut_span_t){ fz_leaf, sizeof(fz_leaf) }, h_str,
                                                 "mountpoint", mp_val, sizeof(mp_val))) &&
              mb_is_ok(mb_zfs_fzap_leaf_insert_u64_array(
                  (mb_mut_span_t){ fz_leaf, sizeof(fz_leaf) }, h_u64, "hist_arr", ha_val, 2U)),
          "Z3 FatZAP insert bytes & u64_array");
    char got_mp[32] = {};
    size_t got_cnt = 0U;
    uint64_t got_ha[2] = {};
    check(mb_is_ok(mb_zfs_fzap_leaf_lookup((mb_span_t){ fz_leaf, sizeof(fz_leaf) }, h_str,
                                           "mountpoint", 1U, sizeof(got_mp), got_mp, &got_cnt)) &&
              got_cnt == sizeof(mp_val) && strcmp(got_mp, "/mnt/zroot") == 0 &&
              mb_is_ok(mb_zfs_fzap_leaf_lookup((mb_span_t){ fz_leaf, sizeof(fz_leaf) }, h_u64,
                                               "hist_arr", 8U, 2U, got_ha, &got_cnt)) &&
              got_cnt == 2U && got_ha[0] == ha_val[0] && got_ha[1] == ha_val[1],
          "Z3 FatZAP lookup bytes & u64_array round-trip");

    uint8_t bpo[48] = {};
    mb_zfs_encode_bpobj_hdr(3ULL, 12288ULL, 4096ULL, 12288ULL,
                            (mb_mut_span_t){ bpo, sizeof(bpo) });
    uint64_t bpo_n = 0ULL, bpo_b = 0ULL;
    memcpy(&bpo_n, bpo + 0U, 8U);
    memcpy(&bpo_b, bpo + 8U, 8U);
    check(bpo_n == 3ULL && bpo_b == 12288ULL, "Z3 bpobj_hdr encode");
}

int main(void) {
    test_maps();
    test_archive();
    test_elf();
    test_signals();
    test_lease();
    test_epoch();
    test_geom();
    test_ufs();
    test_msdos();
    test_netparse();
    test_tcp();
    test_aml();
    test_sched();
    test_power();
    test_accel();
    test_input();
    test_sound();
    test_kld();
    test_panthor();
    test_radeon();
    test_i915();
    test_jail();
    test_security();
    test_pf_viface();
    test_dma_safety_and_riscv();
    test_m10_boards_and_qcom();
    test_m11_dev_machine();
    test_g6_adreno_and_mdss();
    test_g7_nvidia_nova();
    test_z1_zfs_read();
    test_z2_zfs_write();
    test_z3_zfs_control();
    printf("test_lib: maps, archive, elf, signals, lease, epoch, geom, ufs, msdos, netparse, tcp, aml, sched, power, accel, input, sound, kld, panthor, radeon, i915, jail, security, pf_viface, dma_safety_riscv, m10_boards_qcom, m11_dev_machine, g6_adreno_mdss, g7_nvidia_nova, z1_zfs_read, z2_zfs_write, z3_zfs_control passed\n");
    return 0;
}
