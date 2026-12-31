/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 GEOM-Compatible Storage Graph: DISK, PART (GPT/MBR tasting via
 * lib/geom), LABEL (/dev/gpt), MD (memory disks), orphan/spoil over mb_gate_t,
 * and kern.geom.confxml projection (docs/lld/storage-graph.md).
 * Zero raw-boundary lines.
 */

#include <arch/percpu.h>
#include <core/mem.h>
#include <core/sysctl.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/geom.h>
#include <services/vfs.h>

constexpr size_t GEOM_MAX_PROVIDERS = 64U;

static mb_spinlock_t g_geom_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_GEOM);
static mb_geom_provider_t g_providers[GEOM_MAX_PROVIDERS];

static uint32_t geom_gate_cpu_id(void *MB_NULLABLE ctx) {
    (void)ctx;
    return arch_cpu_id();
}
static uint32_t geom_gate_cpu_count(void *MB_NULLABLE ctx) {
    (void)ctx;
    uint32_t n = mb_online_cpu_count();
    return n > 0U ? n : 1U;
}
static void geom_gate_wait(void *MB_NULLABLE ctx) {
    (void)ctx;
    mb_yield();
}
static void geom_gate_wake(void *MB_NULLABLE ctx) {
    (void)ctx;
}

static const mb_lease_world_t g_geom_gate_world = {
    .cpu_id = geom_gate_cpu_id,
    .cpu_count = geom_gate_cpu_count,
    .wait_step = geom_gate_wait,
    .wake_drain = geom_gate_wake,
};

static mb_geom_provider_t *MB_NULLABLE alloc_provider_slot(const char *MB_NONNULL name)
    MB_REQUIRES(!&g_geom_lock) {
    mb_spin_lock(&g_geom_lock);
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        if (!g_providers[i].active) {
            mb_geom_provider_t *pp = &g_providers[i];
            memset(pp, 0, sizeof(*pp));
            pp->active = true;
            mb_dev_ro_latch_init(&pp->ro_latch, false);
            size_t nl = strnlen(name, sizeof(pp->name) - 1U);
            memcpy(pp->name, name, nl);
            pp->name[nl] = '\0';
            mb_gate_init(&pp->gate, &g_geom_gate_world, pp);
            mb_spin_unlock(&g_geom_lock);
            return pp;
        }
    }
    mb_spin_unlock(&g_geom_lock);
    return nullptr;
}

mb_geom_provider_t *MB_NULLABLE mb_geom_find(const char *MB_NONNULL name)
    MB_REQUIRES(!&g_geom_lock) {
    if (strncmp(name, "/dev/", 5U) == 0) {
        name += 5;
    }
    mb_spin_lock(&g_geom_lock);
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        if (g_providers[i].active && !g_providers[i].orphaned &&
            strcmp(g_providers[i].name, name) == 0) {
            mb_geom_provider_t *pp = &g_providers[i];
            mb_spin_unlock(&g_geom_lock);
            return pp;
        }
    }
    mb_spin_unlock(&g_geom_lock);
    return nullptr;
}

mb_geom_provider_t *MB_NULLABLE mb_geom_find_by_kind(enum mb_part_kind kind)
    MB_REQUIRES(!&g_geom_lock) {
    mb_spin_lock(&g_geom_lock);
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        if (g_providers[i].active && !g_providers[i].orphaned &&
            g_providers[i].cls == MB_GEOM_PART && g_providers[i].part_kind == kind) {
            mb_geom_provider_t *pp = &g_providers[i];
            mb_spin_unlock(&g_geom_lock);
            return pp;
        }
    }
    mb_spin_unlock(&g_geom_lock);
    return nullptr;
}

size_t mb_geom_list_providers(mb_geom_provider_t *MB_NULLABLE *MB_NONNULL out, size_t max_out)
    MB_REQUIRES(!&g_geom_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_geom_lock);
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS && n < max_out; i++) {
        if (g_providers[i].active && !g_providers[i].orphaned) {
            out[n++] = &g_providers[i];
        }
    }
    mb_spin_unlock(&g_geom_lock);
    return n;
}

mb_errno_t mb_geom_io(mb_geom_provider_t *MB_NONNULL pp, enum mb_bio_cmd cmd, uint64_t byte_off,
                      void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_errno_t err = mb_gate_enter(&pp->gate);
    if (mb_is_err(err)) {
        return err;
    }
    if (pp->orphaned || !pp->active) {
        mb_gate_leave(&pp->gate);
        return MB_ENXIO;
    }
    if (cmd == MB_BIO_WRITE || cmd == MB_BIO_DELETE) {
        if (pp->read_only || mb_is_err(mb_dev_ro_latch_try_write(&pp->ro_latch))) {
            mb_gate_leave(&pp->gate);
            return MB_EROFS;
        }
    } else if (cmd == MB_BIO_FLUSH &&
               (pp->read_only ||
                atomic_load_explicit(&pp->ro_latch.protect_latched, memory_order_acquire))) {
        /* Never issue even a flush command to a protected read-only host disk. */
        mb_gate_leave(&pp->gate);
        return MB_OK;
    }
    if (cmd == MB_BIO_READ || cmd == MB_BIO_WRITE) {
        if (buf == nullptr || len == 0U || byte_off > pp->media_size ||
            len > pp->media_size - byte_off) {
            mb_gate_leave(&pp->gate);
            return MB_EINVAL;
        }
    } else if (cmd == MB_BIO_DELETE) {
        if (len == 0U || byte_off > pp->media_size || len > pp->media_size - byte_off) {
            mb_gate_leave(&pp->gate);
            return MB_EINVAL;
        }
    }

    mb_errno_t res = MB_ENXIO;
    if (pp->cls == MB_GEOM_PART || pp->cls == MB_GEOM_LABEL) {
        if (pp->parent != nullptr) {
            uint64_t next_off = (cmd == MB_BIO_FLUSH) ? 0ULL : (pp->byte_offset + byte_off);
            res = mb_geom_io(pp->parent, cmd, next_off, buf, len, ctx);
        }
    } else if (pp->cls == MB_GEOM_DISK) {
        if (pp->bdev != nullptr) {
            enum mb_blk_op bop = MB_BLK_READ;
            switch (cmd) {
            case MB_BIO_READ:
                bop = MB_BLK_READ;
                break;
            case MB_BIO_WRITE:
                bop = MB_BLK_WRITE;
                break;
            case MB_BIO_FLUSH:
                bop = MB_BLK_FLUSH;
                break;
            case MB_BIO_DELETE:
                bop = MB_BLK_DISCARD;
                break;
            }
            res = pp->bdev->ops->io(pp->bdev, bop, byte_off, buf, len, ctx);
        }
    } else if (pp->cls == MB_GEOM_MD) {
        if (pp->md_data != nullptr) {
            if (cmd == MB_BIO_READ) {
                memcpy(buf, pp->md_data + byte_off, len);
            } else if (cmd == MB_BIO_WRITE) {
                memcpy(pp->md_data + byte_off, buf, len);
            } else if (cmd == MB_BIO_DELETE) {
                memset(pp->md_data + byte_off, 0, len);
            }
            res = MB_OK;
        }
    }

    mb_gate_leave(&pp->gate);
    return res;
}

static void taste_provider(mb_geom_provider_t *MB_NONNULL disk) MB_REQUIRES(!&g_geom_lock) {
    uint32_t ss = disk->sector_size != 0U ? disk->sector_size : 512U;
    size_t read_len = (size_t)ss * 34U;
    if (disk->media_size < read_len) {
        return;
    }
    uint8_t *hdr_buf = (uint8_t *)mb_kmalloc(read_len, 64U);
    if (hdr_buf == nullptr) {
        return;
    }

    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_errno_t err = mb_geom_io(disk, MB_BIO_READ, 0ULL, hdr_buf, read_len, &can_sleep);
    mb_sleepable_release(&can_sleep);
    if (mb_is_err(err)) {
        mb_kfree(hdr_buf, read_len, 64U);
        return;
    }

    mb_part_table_t *tbl = (mb_part_table_t *)mb_kmalloc(sizeof(mb_part_table_t), alignof(mb_part_table_t));
    if (tbl == nullptr) {
        mb_kfree(hdr_buf, read_len, 64U);
        return;
    }
    err = mb_part_parse((mb_span_t){ hdr_buf, read_len }, ss, disk->media_size / ss, tbl);
    mb_kfree(hdr_buf, read_len, 64U);
    if (mb_is_err(err)) {
        mb_kfree(tbl, sizeof(mb_part_table_t), alignof(mb_part_table_t));
        return;
    }

    char sep = (tbl->scheme == MB_PART_GPT) ? 'p' : 's';
    for (size_t i = 0U; i < tbl->count; i++) {
        const mb_part_entry_t *pe = &tbl->entries[i];
        char pname[48];
        mb_snprintf(pname, sizeof(pname), "%s%c%u", disk->name, sep, (unsigned int)pe->index);
        mb_geom_provider_t *pp = alloc_provider_slot(pname);
        if (pp == nullptr) {
            continue;
        }
        pp->cls = MB_GEOM_PART;
        pp->part_kind = pe->kind;
        pp->part_index = pe->index;
        pp->sector_size = ss;
        pp->byte_offset = pe->start_lba * (uint64_t)ss;
        pp->media_size = pe->sector_count * (uint64_t)ss;
        bool child_ro = disk->read_only;
        mb_dev_ro_latch_retaste(&disk->ro_latch, &child_ro);
        pp->read_only = child_ro;
        if (child_ro &&
            atomic_load_explicit(&disk->ro_latch.protect_latched, memory_order_acquire)) {
            mb_dev_ro_latch_protect(&pp->ro_latch);
        }
        pp->parent = disk;
        mb_devfs_register_geom(pp->name, pp);

        mb_logf("  geom: %s (%s, %llu MiB%s%s)\n", pp->name, mb_part_kind_name(pe->kind),
                (unsigned long long)(pp->media_size / (1024ULL * 1024ULL)),
                pe->label[0] != '\0' ? ", label=" : "", pe->label);

        if (tbl->scheme == MB_PART_GPT && pe->label[0] != '\0') {
            char lname[48];
            mb_snprintf(lname, sizeof(lname), "gpt/%s", pe->label);
            mb_geom_provider_t *lp = alloc_provider_slot(lname);
            if (lp != nullptr) {
                lp->cls = MB_GEOM_LABEL;
                lp->part_kind = pe->kind;
                lp->part_index = pe->index;
                lp->sector_size = ss;
                lp->byte_offset = 0ULL;
                lp->media_size = pp->media_size;
                lp->read_only = pp->read_only;
                if (pp->read_only &&
                    atomic_load_explicit(&pp->ro_latch.protect_latched, memory_order_acquire)) {
                    mb_dev_ro_latch_protect(&lp->ro_latch);
                }
                lp->parent = pp;
                mb_devfs_register_geom(lp->name, lp);
            }
        }
    }
    mb_kfree(tbl, sizeof(mb_part_table_t), alignof(mb_part_table_t));
}

void mb_geom_orphan(mb_geom_provider_t *MB_NONNULL pp) MB_REQUIRES(!&g_geom_lock) {
    if (!pp->active || pp->orphaned) {
        return;
    }
    pp->orphaned = true;
    mb_gate_close(&pp->gate);
    mb_devfs_unregister_geom(pp->name);

    /* Recursively orphan child PART/LABEL providers before draining parent. */
    for (;;) {
        mb_geom_provider_t *child = nullptr;
        mb_spin_lock(&g_geom_lock);
        for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
            if (g_providers[i].active && !g_providers[i].orphaned && g_providers[i].parent == pp) {
                child = &g_providers[i];
                break;
            }
        }
        mb_spin_unlock(&g_geom_lock);
        if (child == nullptr) {
            break;
        }
        mb_geom_orphan(child);
    }

    (void)mb_gate_drain(&pp->gate, 100000ULL);
    if (pp->cls == MB_GEOM_MD && pp->md_data != nullptr) {
        mb_kfree(pp->md_data, pp->md_size, 4096U);
        pp->md_data = nullptr;
    }
    mb_spin_lock(&g_geom_lock);
    pp->active = false;
    pp->bdev = nullptr;
    pp->parent = nullptr;
    mb_spin_unlock(&g_geom_lock);
}

void mb_geom_spoil(mb_geom_provider_t *MB_NONNULL pp) MB_REQUIRES(!&g_geom_lock) {
    if (!pp->active || pp->orphaned) {
        return;
    }
    /* Orphan existing child partitions and re-taste cleanly. */
    for (;;) {
        mb_geom_provider_t *child = nullptr;
        mb_spin_lock(&g_geom_lock);
        for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
            if (g_providers[i].active && !g_providers[i].orphaned && g_providers[i].parent == pp) {
                child = &g_providers[i];
                break;
            }
        }
        mb_spin_unlock(&g_geom_lock);
        if (child == nullptr) {
            break;
        }
        mb_geom_orphan(child);
    }
    taste_provider(pp);
}

mb_errno_t mb_geom_md_create(const char *MB_NONNULL name, size_t size_bytes,
                             mb_geom_provider_t *MB_NULLABLE *MB_NULLABLE out)
    MB_REQUIRES(!&g_geom_lock) {
    if (size_bytes < 4096U || (size_bytes & 511U) != 0U) {
        return MB_EINVAL;
    }
    uint8_t *mem = (uint8_t *)mb_kmalloc(size_bytes, 4096U);
    if (mem == nullptr) {
        return MB_ENOMEM;
    }
    memset(mem, 0, size_bytes);
    mb_geom_provider_t *pp = alloc_provider_slot(name);
    if (pp == nullptr) {
        mb_kfree(mem, size_bytes, 4096U);
        return MB_ENOMEM;
    }
    pp->cls = MB_GEOM_MD;
    pp->media_size = size_bytes;
    pp->sector_size = 512U;
    pp->md_data = mem;
    pp->md_size = size_bytes;
    mb_devfs_register_geom(pp->name, pp);
    if (out != nullptr) {
        *out = pp;
    }
    return MB_OK;
}

static void geom_on_disk_attach(mb_block_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_geom_lock) {
    mb_geom_provider_t *pp = alloc_provider_slot(dev->name);
    if (pp == nullptr) {
        return;
    }
    pp->cls = MB_GEOM_DISK;
    pp->media_size = dev->media_size;
    pp->sector_size = dev->sector_size;
    pp->read_only = dev->read_only;
    mb_dev_ro_latch_init(&pp->ro_latch, dev->read_only);
    pp->bdev = dev;
    mb_devfs_register_geom(pp->name, pp);
    taste_provider(pp);
}

static void geom_on_disk_detach(mb_block_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_geom_lock) {
    mb_geom_provider_t *pp = mb_geom_find(dev->name);
    if (pp != nullptr) {
        mb_geom_orphan(pp);
    }
}

static mb_errno_t geom_sysctl_protected(void *MB_NULLABLE opaque, uint32_t arg,
                                        mb_sysctl_req_t *MB_NONNULL req,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)opaque;
    (void)arg;
    char buf[256] = {};
    (void)mb_geom_format_protected_disks(buf, sizeof(buf));
    return mb_sysctl_out_str(req, buf);
}

static const mb_sysctl_desc_t g_geom_prot_sysctl = {
    .name = "kern.geom.protected_disks",
    .descr = "Internal host disks locked read-only (EROFS latch)",
    .type = MB_SYSCTL_STRING,
    .flags = MB_SYSCTL_RD,
    .handler = geom_sysctl_protected,
};

uint32_t mb_geom_protect_internal_disks(const char *MB_NULLABLE root_from)
    MB_REQUIRES(!&g_geom_lock) {
    char root_disk[32] = {};
    mb_dev_extract_root_disk(root_from, root_disk, sizeof(root_disk));

    uint32_t count = 0U;
    mb_spin_lock(&g_geom_lock);
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        mb_geom_provider_t *disk = &g_providers[i];
        if (!disk->active || disk->orphaned || disk->cls != MB_GEOM_DISK) {
            continue;
        }
        if (!mb_dev_disk_is_protected(true, disk->name, root_disk)) {
            continue;
        }
        disk->read_only = true;
        mb_dev_ro_latch_protect(&disk->ro_latch);
        count++;
        /* Propagate irreversible RO latch to all child PART and LABEL providers. */
        for (size_t j = 0U; j < GEOM_MAX_PROVIDERS; j++) {
            mb_geom_provider_t *ch = &g_providers[j];
            if (!ch->active || ch->orphaned) {
                continue;
            }
            if (ch->parent == disk || (ch->parent != nullptr && ch->parent->parent == disk)) {
                ch->read_only = true;
                mb_dev_ro_latch_protect(&ch->ro_latch);
            }
        }
    }
    mb_spin_unlock(&g_geom_lock);

    if (count > 0U) {
        char list[256] = {};
        (void)mb_geom_format_protected_disks(list, sizeof(list));
        mb_logf("  geom: write-protected %u internal host disk(s) (EROFS latch): %s (root=%s)\n",
                (unsigned int)count, list, root_disk[0] != '\0' ? root_disk : "none");
    }
    return count;
}

size_t mb_geom_format_protected_disks(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_geom_lock) {
    if (cap == 0U) {
        return 0U;
    }
    buf[0] = '\0';
    size_t pos = 0U;
    mb_spin_lock(&g_geom_lock);
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        const mb_geom_provider_t *pp = &g_providers[i];
        if (!pp->active || pp->orphaned || pp->cls != MB_GEOM_DISK) {
            continue;
        }
        if (!atomic_load_explicit(&pp->ro_latch.protect_latched, memory_order_acquire)) {
            continue;
        }
        if (pos > 0U && pos + 1U < cap) {
            buf[pos++] = ',';
        }
        size_t nl = strlen(pp->name);
        for (size_t k = 0U; k < nl && pos + 1U < cap; k++) {
            buf[pos++] = pp->name[k];
        }
    }
    buf[pos] = '\0';
    mb_spin_unlock(&g_geom_lock);
    return pos;
}

void mb_geom_init(void) {
    mb_block_set_callbacks(geom_on_disk_attach, geom_on_disk_detach);
    (void)mb_sysctl_register(&g_geom_prot_sysctl, nullptr);
}

static size_t append_str(char *MB_NONNULL buf, size_t cap, size_t pos, const char *MB_NONNULL s) {
    while (*s != '\0' && pos + 1U < cap) {
        buf[pos++] = *s++;
    }
    if (cap > 0U) {
        buf[pos] = '\0';
    }
    return pos;
}

static const char *part_kind_str(enum mb_part_kind k) {
    switch (k) {
    case MB_PKIND_EFI:
        return "efi";
    case MB_PKIND_FREEBSD_UFS:
        return "freebsd-ufs";
    case MB_PKIND_FREEBSD_BOOT:
        return "freebsd-boot";
    case MB_PKIND_FREEBSD_SWAP:
        return "freebsd-swap";
    case MB_PKIND_FREEBSD_ZFS:
        return "freebsd-zfs";
    case MB_PKIND_MSDOS:
        return "ms-basic-data";
    case MB_PKIND_UNKNOWN:
        return "freebsd-data";
    }
    return "freebsd-data";
}

size_t mb_geom_format_confxml(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_geom_lock) {
    size_t pos = 0U;
    pos = append_str(buf, cap, pos, "<mesh>\n");

    mb_spin_lock(&g_geom_lock);

    /* 1. DISK class */
    pos = append_str(buf, cap, pos, "  <class id=\"0x1\"><name>DISK</name>\n");
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        const mb_geom_provider_t *pp = &g_providers[i];
        if (!pp->active || pp->orphaned || pp->cls != MB_GEOM_DISK) {
            continue;
        }
        const char *mode_str = pp->read_only ? "r1w0e0" : "r1w1e1";
        char line[256];
        mb_snprintf(line, sizeof(line),
                    "    <geom id=\"0x10%zu\"><class ref=\"0x1\"/><name>%s</name><rank>1</rank>\n"
                    "      <provider id=\"0x20%zu\"><geom ref=\"0x10%zu\"/><mode>%s</mode>"
                    "<name>%s</name><mediasize>%llu</mediasize><sectorsize>%u</sectorsize>"
                    "</provider>\n    </geom>\n",
                    i, pp->name, i, i, mode_str, pp->name, (unsigned long long)pp->media_size,
                    (unsigned int)pp->sector_size);
        pos = append_str(buf, cap, pos, line);
    }
    pos = append_str(buf, cap, pos, "  </class>\n");

    /* 2. PART class: one <geom> per parent disk containing its GPT <provider> entries */
    pos = append_str(buf, cap, pos, "  <class id=\"0x2\"><name>PART</name>\n");
    for (size_t d = 0U; d < GEOM_MAX_PROVIDERS; d++) {
        const mb_geom_provider_t *disk = &g_providers[d];
        if (!disk->active || disk->orphaned || disk->cls != MB_GEOM_DISK) {
            continue;
        }
        bool has_parts = false;
        for (size_t p = 0U; p < GEOM_MAX_PROVIDERS; p++) {
            if (g_providers[p].active && !g_providers[p].orphaned &&
                g_providers[p].cls == MB_GEOM_PART && g_providers[p].parent == disk) {
                has_parts = true;
                break;
            }
        }
        if (!has_parts) {
            continue;
        }
        uint64_t secs = (disk->sector_size > 0U) ? (disk->media_size / disk->sector_size) : 0ULL;
        uint64_t last_lba = (secs > 40ULL) ? (secs - 34ULL) : 40ULL;
        char hdr[320];
        mb_snprintf(hdr, sizeof(hdr),
                    "    <geom id=\"0x30%zu\"><class ref=\"0x2\"/><name>%s</name><rank>2</rank>\n"
                    "      <config><scheme>GPT</scheme><entries>128</entries>"
                    "<first>40</first><last>%llu</last><modified>false</modified>"
                    "<state>OK</state></config>\n",
                    d, disk->name, (unsigned long long)last_lba);
        pos = append_str(buf, cap, pos, hdr);
        for (size_t p = 0U; p < GEOM_MAX_PROVIDERS; p++) {
            const mb_geom_provider_t *pp = &g_providers[p];
            if (!pp->active || pp->orphaned || pp->cls != MB_GEOM_PART || pp->parent != disk) {
                continue;
            }
            uint64_t ssz = (pp->sector_size > 0U) ? pp->sector_size : 512ULL;
            uint64_t start_lba = pp->byte_offset / ssz;
            uint64_t nsec = pp->media_size / ssz;
            uint64_t end_lba = (nsec > 0ULL) ? (start_lba + nsec - 1ULL) : start_lba;
            char pline[768];
            mb_snprintf(pline, sizeof(pline),
                        "      <provider id=\"0x40%zu\"><geom ref=\"0x30%zu\"/>"
                        "<mode>r1w1e1</mode><name>%s</name>"
                        "<mediasize>%llu</mediasize><sectorsize>%u</sectorsize>"
                        "<stripesize>0</stripesize><stripeoffset>0</stripeoffset>"
                        "<config><start>%llu</start><end>%llu</end>"
                        "<index>%u</index><type>%s</type><rawtype>0</rawtype><label>%s</label>"
                        "<offset>%llu</offset><length>%llu</length></config></provider>\n",
                        p, d, pp->name, (unsigned long long)pp->media_size,
                        (unsigned int)pp->sector_size, (unsigned long long)start_lba,
                        (unsigned long long)end_lba, (unsigned int)pp->part_index,
                        part_kind_str(pp->part_kind), pp->name, (unsigned long long)pp->byte_offset,
                        (unsigned long long)pp->media_size);
            pos = append_str(buf, cap, pos, pline);
        }
        char cons[160];
        mb_snprintf(cons, sizeof(cons),
                    "      <consumer id=\"0x50%zu\"><geom ref=\"0x30%zu\"/>"
                    "<provider ref=\"0x20%zu\"/><mode>r1w1e1</mode></consumer>\n"
                    "    </geom>\n",
                    d, d, d);
        pos = append_str(buf, cap, pos, cons);
    }
    pos = append_str(buf, cap, pos, "  </class>\n");

    /* 3. LABEL class */
    pos = append_str(buf, cap, pos, "  <class id=\"0x3\"><name>LABEL</name>\n");
    for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
        const mb_geom_provider_t *pp = &g_providers[i];
        if (!pp->active || pp->orphaned || pp->cls != MB_GEOM_LABEL) {
            continue;
        }
        size_t pidx = GEOM_MAX_PROVIDERS;
        if (pp->parent != nullptr) {
            for (size_t j = 0U; j < GEOM_MAX_PROVIDERS; j++) {
                if (&g_providers[j] == pp->parent) {
                    pidx = j;
                    break;
                }
            }
        }
        char line[768];
        if (pidx < GEOM_MAX_PROVIDERS) {
            mb_snprintf(line, sizeof(line),
                        "    <geom id=\"0x60%zu\"><class ref=\"0x3\"/><name>%s</name><rank>3</rank>\n"
                        "      <provider id=\"0x70%zu\"><geom ref=\"0x60%zu\"/><mode>r1w1e1</mode>"
                        "<name>%s</name><mediasize>%llu</mediasize><sectorsize>%u</sectorsize>"
                        "<stripesize>0</stripesize><stripeoffset>0</stripeoffset></provider>\n"
                        "      <consumer id=\"0x80%zu\"><geom ref=\"0x60%zu\"/>"
                        "<provider ref=\"0x40%zu\"/><mode>r1w1e1</mode></consumer>\n"
                        "    </geom>\n",
                        i, pp->parent->name, i, i, pp->name, (unsigned long long)pp->media_size,
                        (unsigned int)pp->sector_size, i, i, pidx);
        } else {
            mb_snprintf(line, sizeof(line),
                        "    <geom id=\"0x60%zu\"><class ref=\"0x3\"/><name>%s</name><rank>3</rank>\n"
                        "      <provider id=\"0x70%zu\"><geom ref=\"0x60%zu\"/><mode>r1w1e1</mode>"
                        "<name>%s</name><mediasize>%llu</mediasize><sectorsize>%u</sectorsize>"
                        "<stripesize>0</stripesize><stripeoffset>0</stripeoffset></provider>\n"
                        "    </geom>\n",
                        i, pp->name, i, i, pp->name, (unsigned long long)pp->media_size,
                        (unsigned int)pp->sector_size);
        }
        pos = append_str(buf, cap, pos, line);
    }
    pos = append_str(buf, cap, pos, "  </class>\n");

    mb_spin_unlock(&g_geom_lock);
    pos = append_str(buf, cap, pos, "</mesh>\n");
    return pos;
}
