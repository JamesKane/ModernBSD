/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 AVL range map with subtree max-gap augmentation.
 * Zero raw-boundary lines (docs/lld/address-spaces.md).
 */

#include <lib/maps.h>
#include <mb/mem.h>

static inline int32_t node_height(const mb_map_node_t *MB_NULLABLE n) {
    return (n != nullptr) ? n->height : 0;
}

static inline uint64_t u64_max(uint64_t a, uint64_t b) {
    return a > b ? a : b;
}

static void update_node(mb_map_node_t *MB_NONNULL n) {
    int32_t lh = node_height(n->left);
    int32_t rh = node_height(n->right);
    n->height = 1 + (lh > rh ? lh : rh);

    uint64_t smin = n->entry.start;
    uint64_t smax = n->entry.end;
    uint64_t mgap = 0ULL;

    if (n->left != nullptr) {
        n->left->parent = n;
        smin = n->left->subtree_min;
        mgap = u64_max(mgap, n->left->max_gap);
        if (n->entry.start > n->left->subtree_max) {
            mgap = u64_max(mgap, n->entry.start - n->left->subtree_max);
        }
    }
    if (n->right != nullptr) {
        n->right->parent = n;
        smax = n->right->subtree_max;
        mgap = u64_max(mgap, n->right->max_gap);
        if (n->right->subtree_min > n->entry.end) {
            mgap = u64_max(mgap, n->right->subtree_min - n->entry.end);
        }
    }
    n->subtree_min = smin;
    n->subtree_max = smax;
    n->max_gap = mgap;
}

static mb_map_node_t *MB_NONNULL rotate_right(mb_map_node_t *MB_NONNULL y) {
    mb_map_node_t *x = y->left;
    mb_map_node_t *t2 = x->right;
    x->right = y;
    y->left = t2;
    x->parent = y->parent;
    y->parent = x;
    if (t2 != nullptr) {
        t2->parent = y;
    }
    update_node(y);
    update_node(x);
    return x;
}

static mb_map_node_t *MB_NONNULL rotate_left(mb_map_node_t *MB_NONNULL x) {
    mb_map_node_t *y = x->right;
    mb_map_node_t *t2 = y->left;
    y->left = x;
    x->right = t2;
    y->parent = x->parent;
    x->parent = y;
    if (t2 != nullptr) {
        t2->parent = x;
    }
    update_node(x);
    update_node(y);
    return y;
}

static mb_map_node_t *MB_NONNULL rebalance(mb_map_node_t *MB_NONNULL n) {
    update_node(n);
    int32_t bal = node_height(n->left) - node_height(n->right);
    if (bal > 1) {
        if (node_height(n->left->left) < node_height(n->left->right)) {
            n->left = rotate_left(n->left);
        }
        return rotate_right(n);
    }
    if (bal < -1) {
        if (node_height(n->right->right) < node_height(n->right->left)) {
            n->right = rotate_right(n->right);
        }
        return rotate_left(n);
    }
    return n;
}

static mb_map_node_t *MB_NONNULL insert_node(mb_map_node_t *MB_NULLABLE root,
                                             mb_map_node_t *MB_NONNULL item) {
    if (root == nullptr) {
        item->left = nullptr;
        item->right = nullptr;
        item->parent = nullptr;
        update_node(item);
        return item;
    }
    if (item->entry.start < root->entry.start) {
        root->left = insert_node(root->left, item);
        root->left->parent = root;
    } else {
        root->right = insert_node(root->right, item);
        root->right->parent = root;
    }
    return rebalance(root);
}

static mb_map_node_t *MB_NONNULL min_node(mb_map_node_t *MB_NONNULL n) {
    while (n->left != nullptr) {
        n = n->left;
    }
    return n;
}

static mb_map_node_t *MB_NULLABLE detach_min(mb_map_node_t *MB_NONNULL n,
                                             mb_map_node_t *MB_NULLABLE *MB_NONNULL out_min) {
    if (n->left == nullptr) {
        *out_min = n;
        mb_map_node_t *r = n->right;
        if (r != nullptr) {
            r->parent = n->parent;
        }
        return r;
    }
    n->left = detach_min(n->left, out_min);
    if (n->left != nullptr) {
        n->left->parent = n;
    }
    return rebalance(n);
}

static mb_map_node_t *MB_NULLABLE delete_by_start(mb_map_node_t *MB_NULLABLE root, uint64_t start,
                                                  mb_map_node_t *MB_NULLABLE *MB_NONNULL removed) {
    if (root == nullptr) {
        return nullptr;
    }
    if (start < root->entry.start) {
        root->left = delete_by_start(root->left, start, removed);
        if (root->left != nullptr) {
            root->left->parent = root;
        }
        return rebalance(root);
    }
    if (start > root->entry.start) {
        root->right = delete_by_start(root->right, start, removed);
        if (root->right != nullptr) {
            root->right->parent = root;
        }
        return rebalance(root);
    }
    *removed = root;
    if (root->left == nullptr) {
        mb_map_node_t *r = root->right;
        if (r != nullptr) {
            r->parent = root->parent;
        }
        return r;
    }
    if (root->right == nullptr) {
        mb_map_node_t *l = root->left;
        l->parent = root->parent;
        return l;
    }
    mb_map_node_t *succ = nullptr;
    mb_map_node_t *new_right = detach_min(root->right, &succ);
    succ->left = root->left;
    succ->right = new_right;
    succ->parent = root->parent;
    if (succ->left != nullptr) {
        succ->left->parent = succ;
    }
    if (succ->right != nullptr) {
        succ->right->parent = succ;
    }
    return rebalance(succ);
}

void mb_map_init(mb_map_t *MB_NONNULL m, const mb_map_ops_t *MB_NONNULL ops) {
    m->root = nullptr;
    m->count = 0U;
    m->ops = *ops;
}

static void clear_subtree(mb_map_t *MB_NONNULL m, mb_map_node_t *MB_NULLABLE n) {
    if (n == nullptr) {
        return;
    }
    clear_subtree(m, n->left);
    clear_subtree(m, n->right);
    if (n->entry.object != nullptr && m->ops.release_obj != nullptr) {
        m->ops.release_obj(m->ops.ctx, n->entry.object);
    }
    m->ops.free_node(m->ops.ctx, n);
}

void mb_map_clear(mb_map_t *MB_NONNULL m) {
    clear_subtree(m, m->root);
    m->root = nullptr;
    m->count = 0U;
}

mb_map_node_t *MB_NULLABLE mb_map_first(const mb_map_t *MB_NONNULL m) {
    return (m->root != nullptr) ? min_node(m->root) : nullptr;
}

mb_map_node_t *MB_NULLABLE mb_map_next(const mb_map_node_t *MB_NONNULL n) {
    if (n->right != nullptr) {
        return min_node(n->right);
    }
    const mb_map_node_t *cur = n;
    mb_map_node_t *p = cur->parent;
    while (p != nullptr && cur == p->right) {
        cur = p;
        p = p->parent;
    }
    return p;
}

mb_map_entry_t *MB_NULLABLE mb_map_find(const mb_map_t *MB_NONNULL m, uint64_t va) {
    mb_map_node_t *cur = m->root;
    while (cur != nullptr) {
        if (va < cur->entry.start) {
            cur = cur->left;
        } else if (va >= cur->entry.end) {
            cur = cur->right;
        } else {
            return &cur->entry;
        }
    }
    return nullptr;
}

static bool has_overlap(const mb_map_t *MB_NONNULL m, uint64_t start, uint64_t end) {
    mb_map_node_t *cur = m->root;
    while (cur != nullptr) {
        if (end <= cur->entry.start) {
            cur = cur->left;
        } else if (start >= cur->entry.end) {
            cur = cur->right;
        } else {
            return true;
        }
    }
    return false;
}

static uint64_t align_up(uint64_t v, uint64_t align) {
    if (align <= 4096ULL) {
        align = 4096ULL;
    }
    uint64_t rem = v & (align - 1ULL);
    if (rem == 0ULL) {
        return v;
    }
    uint64_t out = 0ULL;
    if (ckd_add(&out, v, align - rem)) {
        return UINT64_MAX;
    }
    return out;
}

bool mb_map_find_space(const mb_map_t *MB_NONNULL m, uint64_t min_va, uint64_t max_va,
                       uint64_t len, uint64_t align, uint64_t hint, uint64_t *MB_NONNULL out_va) {
    if (len == 0ULL || (len & 4095ULL) != 0ULL || min_va >= max_va) {
        return false;
    }
    if (align < 4096ULL) {
        align = 4096ULL;
    }

    /* Try caller's hint first if within [min_va, max_va). */
    if (hint >= min_va && hint < max_va) {
        uint64_t h = align_up(hint, align);
        uint64_t hend = 0ULL;
        if (h < max_va && !ckd_add(&hend, h, len) && hend <= max_va && !has_overlap(m, h, hend)) {
            *out_va = h;
            return true;
        }
    }

    /* Scan gaps starting from min_va (O(k) skipping non-overlapping subtrees). */
    uint64_t cursor = align_up(min_va, align);
    mb_map_node_t *cur = mb_map_first(m);
    while (cur != nullptr) {
        if (cur->entry.end <= cursor) {
            cur = mb_map_next(cur);
            continue;
        }
        uint64_t cand_end = 0ULL;
        if (!ckd_add(&cand_end, cursor, len) && cand_end <= cur->entry.start &&
            cand_end <= max_va) {
            *out_va = cursor;
            return true;
        }
        cursor = align_up(cur->entry.end, align);
        if (cursor >= max_va) {
            return false;
        }
        cur = mb_map_next(cur);
    }
    uint64_t cand_end = 0ULL;
    if (!ckd_add(&cand_end, cursor, len) && cand_end <= max_va) {
        *out_va = cursor;
        return true;
    }
    return false;
}

mb_errno_t mb_map_insert(mb_map_t *MB_NONNULL m, const mb_map_entry_t *MB_NONNULL e) {
    if (e->start >= e->end || (e->start & 4095ULL) != 0ULL || (e->end & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }
    if (has_overlap(m, e->start, e->end)) {
        return MB_EEXIST;
    }
    mb_map_node_t *node = m->ops.alloc_node(m->ops.ctx);
    if (node == nullptr) {
        return MB_ENOMEM;
    }
    memset(node, 0, sizeof(*node));
    node->entry = *e;
    if (e->object != nullptr && m->ops.retain_obj != nullptr) {
        m->ops.retain_obj(m->ops.ctx, e->object);
    }
    m->root = insert_node(m->root, node);
    m->root->parent = nullptr;
    m->count++;
    return MB_OK;
}

static mb_map_node_t *MB_NULLABLE find_first_overlap(const mb_map_t *MB_NONNULL m, uint64_t start,
                                                     uint64_t end) {
    mb_map_node_t *cur = m->root;
    mb_map_node_t *best = nullptr;
    while (cur != nullptr) {
        if (cur->entry.end <= start) {
            cur = cur->right;
        } else {
            if (cur->entry.start < end) {
                best = cur;
            }
            cur = cur->left;
        }
    }
    return best;
}

mb_errno_t mb_map_remove_range(mb_map_t *MB_NONNULL m, uint64_t start, uint64_t end,
                               mb_map_removed_cb_t MB_NULLABLE cb, void *MB_NULLABLE cb_ctx) {
    if (start >= end || (start & 4095ULL) != 0ULL || (end & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }
    /* Pre-allocate 1 spare node in case a single entry must be split into left + right. */
    mb_map_node_t *spare = m->ops.alloc_node(m->ops.ctx);
    if (spare == nullptr) {
        return MB_ENOMEM;
    }
    bool spare_used = false;

    for (;;) {
        mb_map_node_t *hit = find_first_overlap(m, start, end);
        if (hit == nullptr) {
            break;
        }
        mb_map_entry_t e = hit->entry;
        uint64_t cut_s = e.start > start ? e.start : start;
        uint64_t cut_e = e.end < end ? e.end : end;
        uint64_t cut_off = e.offset + (cut_s - e.start);

        mb_map_node_t *removed = nullptr;
        m->root = delete_by_start(m->root, e.start, &removed);
        if (m->root != nullptr) {
            m->root->parent = nullptr;
        }
        m->count--;

        if (cb != nullptr) {
            cb(cut_s, cut_e, e.object, cut_off, cb_ctx);
        }

        bool has_left = (e.start < start);
        bool has_right = (e.end > end);

        if (has_left && has_right) {
            /* Reuse removed node for left, spare node for right. */
            removed->entry = e;
            removed->entry.end = start;
            m->root = insert_node(m->root, removed);
            m->root->parent = nullptr;
            m->count++;

            memset(spare, 0, sizeof(*spare));
            spare->entry = e;
            spare->entry.start = end;
            spare->entry.offset = e.offset + (end - e.start);
            if (e.object != nullptr && m->ops.retain_obj != nullptr) {
                m->ops.retain_obj(m->ops.ctx, e.object);
            }
            m->root = insert_node(m->root, spare);
            m->root->parent = nullptr;
            m->count++;
            spare_used = true;
            break;
        } else if (has_left) {
            removed->entry = e;
            removed->entry.end = start;
            m->root = insert_node(m->root, removed);
            m->root->parent = nullptr;
            m->count++;
        } else if (has_right) {
            removed->entry = e;
            removed->entry.start = end;
            removed->entry.offset = e.offset + (end - e.start);
            m->root = insert_node(m->root, removed);
            m->root->parent = nullptr;
            m->count++;
        } else {
            if (e.object != nullptr && m->ops.release_obj != nullptr) {
                m->ops.release_obj(m->ops.ctx, e.object);
            }
            m->ops.free_node(m->ops.ctx, removed);
        }
    }

    if (!spare_used) {
        m->ops.free_node(m->ops.ctx, spare);
    }
    return MB_OK;
}

mb_errno_t mb_map_protect_range(mb_map_t *MB_NONNULL m, uint64_t start, uint64_t end,
                                uint8_t new_prot) {
    if (start >= end || (start & 4095ULL) != 0ULL || (end & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }

    /* Validate max_prot across all overlapping entries first so failures leave map unchanged. */
    for (mb_map_node_t *n = find_first_overlap(m, start, end);
         n != nullptr && n->entry.start < end; n = mb_map_next(n)) {
        if ((new_prot & ~n->entry.max_prot) != 0U) {
            return MB_EACCES;
        }
    }

    /* Pre-allocate up to 2 spare nodes for boundary splits (left & right). */
    mb_map_node_t *spares[2] = { m->ops.alloc_node(m->ops.ctx), m->ops.alloc_node(m->ops.ctx) };
    if (spares[0] == nullptr || spares[1] == nullptr) {
        if (spares[0] != nullptr) {
            m->ops.free_node(m->ops.ctx, spares[0]);
        }
        if (spares[1] != nullptr) {
            m->ops.free_node(m->ops.ctx, spares[1]);
        }
        return MB_ENOMEM;
    }
    size_t spare_idx = 0U;

    uint64_t cur_va = start;
    while (cur_va < end) {
        mb_map_node_t *hit = find_first_overlap(m, cur_va, end);
        if (hit == nullptr) {
            break;
        }
        mb_map_entry_t e = hit->entry;
        uint64_t mid_s = e.start > cur_va ? e.start : cur_va;
        uint64_t mid_e = e.end < end ? e.end : end;

        if (e.start == mid_s && e.end == mid_e) {
            hit->entry.prot = new_prot;
            cur_va = mid_e;
            continue;
        }

        mb_map_node_t *removed = nullptr;
        m->root = delete_by_start(m->root, e.start, &removed);
        if (m->root != nullptr) {
            m->root->parent = nullptr;
        }
        m->count--;

        /* Middle protected piece reuses removed node. */
        removed->entry = e;
        removed->entry.start = mid_s;
        removed->entry.end = mid_e;
        removed->entry.offset = e.offset + (mid_s - e.start);
        removed->entry.prot = new_prot;
        m->root = insert_node(m->root, removed);
        m->root->parent = nullptr;
        m->count++;

        if (e.start < mid_s) {
            mb_map_node_t *ln = spares[spare_idx++];
            memset(ln, 0, sizeof(*ln));
            ln->entry = e;
            ln->entry.end = mid_s;
            if (e.object != nullptr && m->ops.retain_obj != nullptr) {
                m->ops.retain_obj(m->ops.ctx, e.object);
            }
            m->root = insert_node(m->root, ln);
            m->root->parent = nullptr;
            m->count++;
        }
        if (mid_e < e.end) {
            mb_map_node_t *rn = spares[spare_idx++];
            memset(rn, 0, sizeof(*rn));
            rn->entry = e;
            rn->entry.start = mid_e;
            rn->entry.offset = e.offset + (mid_e - e.start);
            if (e.object != nullptr && m->ops.retain_obj != nullptr) {
                m->ops.retain_obj(m->ops.ctx, e.object);
            }
            m->root = insert_node(m->root, rn);
            m->root->parent = nullptr;
            m->count++;
        }
        cur_va = mid_e;
    }

    while (spare_idx < 2U) {
        m->ops.free_node(m->ops.ctx, spares[spare_idx++]);
    }
    return MB_OK;
}
