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
    if (cmd == MB_BIO_WRITE && pp->read_only) {
        mb_gate_leave(&pp->gate);
        return MB_EROFS;
    }
    if (cmd != MB_BIO_FLUSH) {
        if (buf == nullptr || len == 0U || byte_off > pp->media_size ||
            len > pp->media_size - byte_off) {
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
            enum mb_blk_op bop = (cmd == MB_BIO_READ)
                                     ? MB_BLK_READ
                                     : ((cmd == MB_BIO_WRITE) ? MB_BLK_WRITE : MB_BLK_FLUSH);
            res = pp->bdev->ops->io(pp->bdev, bop, byte_off, buf, len, ctx);
        }
    } else if (pp->cls == MB_GEOM_MD) {
        if (pp->md_data != nullptr) {
            if (cmd == MB_BIO_READ) {
                memcpy(buf, pp->md_data + byte_off, len);
            } else if (cmd == MB_BIO_WRITE) {
                memcpy(pp->md_data + byte_off, buf, len);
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
        pp->read_only = disk->read_only;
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

void mb_geom_init(void) {
    mb_block_set_callbacks(geom_on_disk_attach, geom_on_disk_detach);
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

size_t mb_geom_format_confxml(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_geom_lock) {
    size_t pos = 0U;
    pos = append_str(buf, cap, pos, "<mesh>\n");
    static const char *const k_cls_names[4] = { "DISK", "PART", "LABEL", "MD" };
    for (uint8_t c = 0U; c < 4U; c++) {
        pos = append_str(buf, cap, pos, "  <class><name>");
        pos = append_str(buf, cap, pos, k_cls_names[c]);
        pos = append_str(buf, cap, pos, "</name>\n");
        mb_spin_lock(&g_geom_lock);
        for (size_t i = 0U; i < GEOM_MAX_PROVIDERS; i++) {
            const mb_geom_provider_t *pp = &g_providers[i];
            if (!pp->active || pp->orphaned || (uint8_t)pp->cls != c) {
                continue;
            }
            char line[160];
            mb_snprintf(line, sizeof(line),
                        "    <geom><name>%s</name><provider><name>%s</name>"
                        "<mediasize>%llu</mediasize><sectorsize>%u</sectorsize>"
                        "</provider></geom>\n",
                        pp->name, pp->name, (unsigned long long)pp->media_size,
                        (unsigned int)pp->sector_size);
            pos = append_str(buf, cap, pos, line);
        }
        mb_spin_unlock(&g_geom_lock);
        pos = append_str(buf, cap, pos, "  </class>\n");
    }
    pos = append_str(buf, cap, pos, "</mesh>\n");
    return pos;
}
