/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_common.h>
#include <rte_debug.h>

#include "pctrie.h"

/* The entry of a group. */
#define GROUP_ENTRY(g)  ((uint64_t)(uintptr_t)(g) | PCTRIE_T_GROUP)

/* The entry that points to the skip s. */
static inline uint64_t
skip_entry(const struct pctrie_skip *s)
{
	unsigned int end = s->hdr.start + s->hdr.nb_bytes;
	uint64_t byte, tag;

	byte = (uint64_t)(end & PCTRIE_BYTE_MASK) << PCTRIE_BYTE_SHIFT;
	tag = pctrie_node_kind(s) == PCTRIE_K_WIDE_SKIP ? PCTRIE_T_WIDE_SKIP : PCTRIE_T_SKIP;

	return (uint64_t)(uintptr_t)s | byte | tag;
}

/* The key bytes skipped by a skip that starts at key byte byte_idx. */
static inline const uint8_t *
skip_bytes(const struct pctrie_skip *s, unsigned int byte_idx)
{
	return (const uint8_t *)s->pattern + byte_idx;
}

/* A group whose slots all hold the entry fill. */
static struct pctrie_group *
group_new(struct pctrie_pool *p, uint64_t fill)
{
	struct pctrie_group *g = pctrie_pool_get(p, PCTRIE_K_GROUP);
	unsigned int i;

	for (i = 0; i < RTE_DIM(g->slots); i++)
		pctrie_slot_init(&g->slots[i], fill);

	return g;
}

/*
 * The entry of a new skip over the nb_bytes key bytes found at bytes, which
 * sit at key byte byte_idx: miss[i] when the key first differs at the i-th of
 * them, next when it matches. The skip is wide unless all its miss leaves are
 * the same.
 */
static uint64_t
skip_new(struct pctrie_pool *p, const uint8_t *bytes, unsigned int byte_idx,
	 unsigned int nb_bytes, const uint64_t *miss, uint64_t next)
{
	unsigned int kind = pctrie_skip_kind(miss, nb_bytes);
	uint8_t pattern[PCTRIE_KEY_MAX] = {0};
	uint8_t mask[PCTRIE_KEY_MAX] = {0};
	struct pctrie_skip *s;
	unsigned int i;

	RTE_ASSERT(nb_bytes >= 1 && byte_idx + nb_bytes <= PCTRIE_KEY_MAX);
	memcpy(pattern + byte_idx, bytes, nb_bytes);
	memset(mask + byte_idx, UINT8_MAX, nb_bytes);
	s = pctrie_pool_get(p, kind);
	memcpy(s->pattern, pattern, sizeof(s->pattern));
	memcpy(s->mask, mask, sizeof(s->mask));
	s->hdr.nb_bytes = nb_bytes;
	s->hdr.start = byte_idx;
	for (i = 0; i < (kind == PCTRIE_K_WIDE_SKIP ? nb_bytes : 1); i++)
		pctrie_slot_init(pctrie_skip_miss_slot(s, i), miss[i]);

	pctrie_slot_init(&s->next, next);

	return skip_entry(s);
}

/*
 * The entry of a skip over the nb_bytes key bytes found at bytes, at key byte
 * byte_idx, whose miss leaves are miss. When next is a skip too, both become
 * one, with the miss leaves of next after the others: *merged is then next,
 * to retire once the entry is published.
 */
static uint64_t
skip_merged(struct pctrie_pool *p, const uint8_t *bytes, unsigned int nb_bytes,
	    unsigned int byte_idx, const uint64_t *miss, uint64_t next,
	    struct pctrie_skip **merged)
{
	uint64_t all_miss[PCTRIE_KEY_MAX];
	uint8_t all_bytes[PCTRIE_KEY_MAX];
	struct pctrie_skip *s2 = NULL;
	unsigned int nb_next = 0;

	memcpy(all_bytes, bytes, nb_bytes);
	memcpy(all_miss, miss, nb_bytes * sizeof(*miss));
	if (PCTRIE_IS_SKIP(next)) {
		s2 = PCTRIE_PTR(next);
		nb_next = s2->hdr.nb_bytes;
		memcpy(all_bytes + nb_bytes, skip_bytes(s2, byte_idx + nb_bytes), nb_next);
		pctrie_skip_miss_read(s2, 0, nb_next, all_miss + nb_bytes);
		next = pctrie_load(&s2->next);
	}

	*merged = s2;

	return skip_new(p, all_bytes, byte_idx, nb_bytes + nb_next, all_miss, next);
}

/*
 * Writing a route in the slots it covers.
 */

/* The first index after the block of 1 << bits indexes that holds i. */
static inline uint32_t
block_end(uint32_t i, unsigned int bits)
{
	return (i | ((UINT32_C(1) << bits) - 1)) + 1;
}

static void leaf_write_skip(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
			    unsigned int depth, unsigned int from, int len, uint64_t leaf);

/*
 * Write leaf, the leaf of a route of length len, in the slots first to
 * end - 1 of an array of slots and in all that is below them. Every leaf
 * found there, and every miss leaf of a skip, is replaced unless it belongs
 * to a route longer than len.
 *
 * The array has 1 << bits slots at the given depth, indexed by the last bits
 * of the key before that depth.
 *
 * A leaf of a route longer than len tells more: that route covers the block
 * of the slots of its prefix, where nothing belongs to the route of length
 * len. The block is stepped over at once.
 *
 * Each slot is written on its own: a lookup sees the old or the new leaf.
 * No node is taken: a skip below the route keeps its kind, as its miss
 * leaves stay all the same, or stay different.
 */
static void
leaf_write_slots(struct pctrie_tbl *t, pctrie_slot_t *slots, uint32_t first, uint32_t end,
		 unsigned int depth, unsigned int bits, int len, uint64_t leaf)
{
	uint32_t i = first;

	while (i < end) {
		pctrie_slot_t *leaf_slot = &slots[i];
		uint64_t e = pctrie_load(leaf_slot);
		struct pctrie_skip *s = NULL;
		int owner_len;

		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			leaf_write_slots(t, g->slots, 0, RTE_DIM(g->slots),
					 depth + PCTRIE_LEVEL_BITS, PCTRIE_LEVEL_BITS, len, leaf);
			i++;
			continue;
		}

		if (PCTRIE_IS_SKIP(e)) {
			s = PCTRIE_PTR(e);
			leaf_slot = pctrie_skip_miss_slot(s, 0);
			e = pctrie_load(leaf_slot);
		}

		owner_len = PCTRIE_LEAF_LEN(e);
		if (owner_len > len) {
			/* the route that owns the leaf covers the whole array */
			if (owner_len < (int)(depth - bits))
				break;

			i = block_end(i, depth - owner_len);
			continue;
		}

		if (s != NULL)
			leaf_write_skip(t, &slots[i], s, depth, 0, len, leaf);
		else
			pctrie_slot_publish(leaf_slot, leaf);

		i++;
	}
}

/* Write a leaf below a slot at the given depth. */
static void
leaf_write(struct pctrie_tbl *t, pctrie_slot_t *slot, unsigned int depth, int len, uint64_t leaf)
{
	leaf_write_slots(t, slot, 0, 1, depth, 0, len, leaf);
}

/*
 * Rewrite with leaf the miss leaves of the skip s, found in slot at depth,
 * from its byte from on, and the leaves below it, that belong to a route of
 * length len or shorter. When a route starts or stops ending inside the
 * skip, the leaves no longer fit its kind: a skip of the other kind replaces
 * it, which the pool owns.
 */
static void
leaf_write_skip(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
		unsigned int depth, unsigned int from, int len, uint64_t leaf)
{
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	unsigned int i, nb_written;
	bool below = true;
	uint64_t e;

	pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss);
	for (i = from; i < s->hdr.nb_bytes; i++) {
		/* a longer route ends there, and it covers all that follows */
		if (PCTRIE_LEAF_LEN(miss[i]) > len) {
			below = false;
			break;
		}

		miss[i] = leaf;
	}

	if (below)
		leaf_write(t, &s->next, depth + PCTRIE_LEVEL_BITS * s->hdr.nb_bytes, len, leaf);

	if (pctrie_skip_kind(miss, s->hdr.nb_bytes) == pctrie_node_kind(s)) {
		nb_written = pctrie_node_kind(s) == PCTRIE_K_WIDE_SKIP ? s->hdr.nb_bytes : 1;
		for (i = from; i < nb_written; i++)
			if (miss[i] != pctrie_load(pctrie_skip_miss_slot(s, i)))
				pctrie_slot_publish(pctrie_skip_miss_slot(s, i), miss[i]);
		return;
	}

	e = skip_new(&t->pool, skip_bytes(s, byte_idx), byte_idx, s->hdr.nb_bytes, miss,
		     pctrie_load(&s->next));
	pctrie_slot_publish(slot, e);
	pctrie_pool_retire(&t->pool, s);
}

/*
 * Write a leaf in the slots of a group at the given depth that a route ending
 * inside its byte covers.
 */
static void
leaf_write_group(struct pctrie_tbl *t, struct pctrie_group *g, const uint8_t *key,
		 unsigned int len, unsigned int depth, uint64_t leaf)
{
	unsigned int first = key[depth / PCTRIE_LEVEL_BITS];
	unsigned int end = first + (1u << (depth + PCTRIE_LEVEL_BITS - len));

	leaf_write_slots(t, g->slots, first, end, depth + PCTRIE_LEVEL_BITS, PCTRIE_LEVEL_BITS,
			 len, leaf);
}

/* Write a leaf in the root slots of a route no longer than the root bits. */
static void
leaf_write_root(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t leaf)
{
	uint32_t first = len != 0 ? pctrie_root_index(key, t->root_shift) : 0;

	leaf_write_slots(t, t->root, first, first + (UINT32_C(1) << (t->root_bits - len)),
			 t->root_bits, t->root_bits, len, leaf);
}

/*
 * Adding a route.
 */

/*
 * The entry of a slot at the given depth that only holds the route key/len,
 * longer than depth: a skip over its whole bytes, then a group when it ends
 * inside a byte. inherit is the leaf of the addresses the route does not
 * cover.
 */
static uint64_t
branch_new(struct pctrie_pool *p, const uint8_t *key, unsigned int len,
	   unsigned int depth, uint64_t inherit, uint64_t leaf)
{
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	unsigned int nb_bytes = len / PCTRIE_LEVEL_BITS - byte_idx;
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	uint64_t below = leaf;
	unsigned int i;

	if (len % PCTRIE_LEVEL_BITS != 0) {
		unsigned int first = key[len / PCTRIE_LEVEL_BITS];
		unsigned int end = first + (1u << (PCTRIE_LEVEL_BITS - len % PCTRIE_LEVEL_BITS));
		struct pctrie_group *g = group_new(p, inherit);

		for (i = first; i < end; i++)
			pctrie_slot_init(&g->slots[i], leaf);

		below = GROUP_ENTRY(g);
	}

	if (nb_bytes == 0)
		return below;

	for (i = 0; i < nb_bytes; i++)
		miss[i] = inherit;

	return skip_new(p, key + byte_idx, byte_idx, nb_bytes, miss, below);
}

/*
 * Number of leading bytes of a skip at the given depth that the route key/len
 * follows.
 */
static unsigned int
skip_matched_count(const struct pctrie_skip *s, const uint8_t *key, unsigned int len,
		   unsigned int depth)
{
	const uint8_t *bytes = skip_bytes(s, depth / PCTRIE_LEVEL_BITS);
	unsigned int nb_matched = 0;

	while (nb_matched < s->hdr.nb_bytes &&
	       len >= depth + PCTRIE_LEVEL_BITS * (nb_matched + 1) &&
	       key[depth / PCTRIE_LEVEL_BITS + nb_matched] == bytes[nb_matched])
		nb_matched++;

	return nb_matched;
}

/* Where the route key/len leaves the skip s found at depth. */
struct split_pos {
	struct pctrie_skip *s;
	const uint8_t *bytes;           /* the bytes of s */
	unsigned int nb_matched;        /* bytes of s the route follows */
	unsigned int split_depth;       /* depth of the split byte */
	unsigned int split_idx;         /* index of the split byte in the key */
	unsigned int nb_rest;           /* bytes of s after the split byte */
};

/*
 * The entry that follows the split byte: a skip over the bytes of s after it,
 * with their miss leaves, or the entry s leads to when there is none.
 */
static uint64_t
split_after(struct pctrie_pool *p, const struct split_pos *sp)
{
	uint64_t next = pctrie_load(&sp->s->next);
	uint64_t miss[PCTRIE_KEY_MAX - 1];

	if (sp->nb_rest == 0)
		return next;

	pctrie_skip_miss_read(sp->s, sp->nb_matched + 1, sp->nb_rest, miss);

	return skip_new(p, sp->bytes + sp->nb_matched + 1, sp->split_idx + 1, sp->nb_rest, miss,
			next);
}

/*
 * The route ends inside the split byte: it covers some slots of the group g
 * that replaces the byte, maybe the slot of the old path, and then what the
 * shorter routes held below that slot.
 */
static void
skip_split_inside(struct pctrie_tbl *t, struct pctrie_group *g, const struct split_pos *sp,
		  const uint8_t *key, unsigned int len, uint64_t leaf)
{
	uint8_t old_byte = sp->bytes[sp->nb_matched];
	unsigned int first = key[sp->split_idx];
	unsigned int last = first + (1u << (sp->split_depth + PCTRIE_LEVEL_BITS - len)) - 1;
	unsigned int i;

	for (i = first; i <= last; i++)
		pctrie_slot_init(&g->slots[i], leaf);

	pctrie_slot_init(&g->slots[old_byte], split_after(&t->pool, sp));
	if (first <= old_byte && old_byte <= last)
		leaf_write(t, &g->slots[old_byte], sp->split_depth + PCTRIE_LEVEL_BITS, len, leaf);
}

/*
 * The route has another value for the split byte: the group g that replaces
 * the byte leads to the old path and to the route.
 */
static void
skip_split_fork(struct pctrie_pool *p, struct pctrie_group *g, const struct split_pos *sp,
		const uint8_t *key, unsigned int len, uint64_t leaf)
{
	uint64_t miss = pctrie_skip_miss(sp->s, sp->nb_matched);
	uint64_t branch;

	pctrie_slot_init(&g->slots[sp->bytes[sp->nb_matched]], split_after(p, sp));
	branch = branch_new(p, key, len, sp->split_depth + PCTRIE_LEVEL_BITS, miss, leaf);
	pctrie_slot_init(&g->slots[key[sp->split_idx]], branch);
}

/*
 * The route key/len follows the first nb_matched bytes of the skip s found in
 * a slot at the given depth, then leaves it at the split byte, inside which
 * it ends or which it does not follow. Replace the skip by a skip over the
 * matched bytes if any, a group for the split byte and a skip over the bytes
 * after it if any.
 */
static void
skip_split(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
	   const uint8_t *key, unsigned int len, unsigned int depth,
	   unsigned int nb_matched, uint64_t leaf)
{
	struct split_pos sp = {
		.s = s,
		.bytes = skip_bytes(s, depth / PCTRIE_LEVEL_BITS),
		.nb_matched = nb_matched,
		.split_depth = depth + PCTRIE_LEVEL_BITS * nb_matched,
		.split_idx = depth / PCTRIE_LEVEL_BITS + nb_matched,
		.nb_rest = s->hdr.nb_bytes - nb_matched - 1,
	};
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	struct pctrie_pool *p = &t->pool;
	struct pctrie_group *g;
	uint64_t e;

	g = group_new(p, pctrie_skip_miss(s, nb_matched));
	if (len < sp.split_depth + PCTRIE_LEVEL_BITS)
		skip_split_inside(t, g, &sp, key, len, leaf);
	else
		skip_split_fork(p, g, &sp, key, len, leaf);

	e = GROUP_ENTRY(g);
	if (nb_matched > 0) {
		pctrie_skip_miss_read(s, 0, nb_matched, miss);
		e = skip_new(p, sp.bytes, depth / PCTRIE_LEVEL_BITS, nb_matched, miss, e);
	}

	pctrie_slot_publish(slot, e);
	pctrie_pool_retire(p, s);
}

/*
 * The route key/len follows all the bytes of the skip s found in a slot at
 * the given depth, which leads to the leaf of the route ending with it, and
 * goes further: replace the skip by a skip that also covers the whole bytes
 * of the route, then a group when it ends inside a byte.
 */
static void
skip_extend(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
	    const uint8_t *key, unsigned int len, unsigned int depth, uint64_t leaf)
{
	unsigned int end = depth + PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;
	uint64_t below = pctrie_load(&s->next);
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	struct pctrie_pool *p = &t->pool;
	struct pctrie_skip *branch;
	uint64_t e;

	/* what the route takes below the old end: a group, a skip, or both */
	e = branch_new(p, key, len, end, below, leaf);
	if (!PCTRIE_IS_SKIP(e)) {
		pctrie_slot_publish(&s->next, e);
		return;
	}

	pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss);
	e = skip_merged(p, skip_bytes(s, depth / PCTRIE_LEVEL_BITS), s->hdr.nb_bytes,
			depth / PCTRIE_LEVEL_BITS, miss, e, &branch);
	pctrie_slot_publish(slot, e);
	pctrie_pool_retire(p, s);

	/* no lookup ever reached it */
	pctrie_pool_put(p, branch);
}

/* Add the route key/len, or change its next hop: the pool owns its nodes. */
void
pctrie_add(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t nh)
{
	const uint64_t leaf = PCTRIE_LEAF(nh, len);
	pctrie_slot_t *slot;
	unsigned int depth;

	if (len <= t->root_bits) {
		leaf_write_root(t, key, len, leaf);
		return;
	}

	slot = &t->root[pctrie_root_index(key, t->root_shift)];
	depth = t->root_bits;
	for (;;) {
		uint64_t e = pctrie_load(slot);

		if (len == depth) {
			/* the route ends at this slot */
			leaf_write(t, slot, depth, len, leaf);
			return;
		}

		if (PCTRIE_TAG(e) == PCTRIE_T_LEAF) {
			pctrie_slot_publish(slot, branch_new(&t->pool, key, len, depth, e, leaf));
			return;
		}

		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			if (len < depth + PCTRIE_LEVEL_BITS) {
				leaf_write_group(t, g, key, len, depth, leaf);
				return;
			}

			slot = &g->slots[key[depth / PCTRIE_LEVEL_BITS]];
			depth += PCTRIE_LEVEL_BITS;
		} else {
			struct pctrie_skip *s = PCTRIE_PTR(e);
			unsigned int nb_matched = skip_matched_count(s, key, len, depth);
			unsigned int end = depth + PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;

			if (len == depth + PCTRIE_LEVEL_BITS * nb_matched &&
			    nb_matched < s->hdr.nb_bytes) {
				/* the route ends between two bytes of the skip */
				leaf_write_skip(t, slot, s, depth, nb_matched, len, leaf);
				return;
			}

			if (nb_matched < s->hdr.nb_bytes) {
				skip_split(t, slot, s, key, len, depth, nb_matched, leaf);
				return;
			}

			if (len > end && PCTRIE_TAG(pctrie_load(&s->next)) == PCTRIE_T_LEAF) {
				skip_extend(t, slot, s, key, len, depth, leaf);
				return;
			}

			slot = &s->next;
			depth = end;
		}
	}
}

/*
 * Deleting a route.
 */

/*
 * After a delete below it, give back to the group g of a slot at the given
 * depth the shape its routes call for: left with one branch it becomes a
 * skip, with none it disappears. Return false when the slot keeps it.
 */
static bool
group_compact(struct pctrie_pool *p, pctrie_slot_t *slot, struct pctrie_group *g,
	      unsigned int depth)
{
	unsigned int nb_branches = 0, branch = 0, i;
	struct pctrie_skip *merged = NULL;
	uint64_t entry, inherited;
	uint8_t byte;

	for (i = 0; i < RTE_DIM(g->slots); i++) {
		if (!pctrie_slot_is_branch(pctrie_load(&g->slots[i]), depth))
			continue;

		nb_branches++;
		if (nb_branches == 2)
			return false;

		branch = i;
	}

	if (nb_branches == 0) {
		/* every slot holds the same inherited leaf */
		entry = pctrie_load(&g->slots[0]);
	} else {
		/* any other slot holds the inherited leaf */
		inherited = pctrie_load(&g->slots[branch ^ 1]);
		byte = branch;
		entry = skip_merged(p, &byte, 1, depth / PCTRIE_LEVEL_BITS, &inherited,
				    pctrie_load(&g->slots[branch]), &merged);
	}

	pctrie_slot_publish(slot, entry);
	pctrie_pool_retire(p, g);
	if (merged != NULL)
		pctrie_pool_retire(p, merged);

	return true;
}

/*
 * The same for the skip s of a slot: followed by a skip it is merged with it,
 * and when its last route is gone it ends with the longest route ending
 * inside it, or disappears with none. Return false when the slot keeps it.
 */
static bool
skip_compact(struct pctrie_pool *p, pctrie_slot_t *slot, struct pctrie_skip *s,
	     unsigned int depth)
{
	unsigned int end = depth + PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	const uint8_t *bytes = skip_bytes(s, byte_idx);
	uint64_t next = pctrie_load(&s->next);
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	struct pctrie_skip *merged = NULL;
	unsigned int nb_bytes;
	uint64_t entry;
	int last;

	if (PCTRIE_IS_SKIP(next)) {
		pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss);
		entry = skip_merged(p, bytes, s->hdr.nb_bytes, byte_idx, miss, next, &merged);
	} else if (PCTRIE_TAG(next) == PCTRIE_T_LEAF && PCTRIE_LEAF_LEN(next) < (int)end) {
		/* the route the skip ended with is gone */
		last = PCTRIE_LEAF_LEN(next);
		if (last <= (int)depth) {
			entry = pctrie_skip_miss(s, 0);
		} else {
			nb_bytes = (last - depth) / PCTRIE_LEVEL_BITS;
			pctrie_skip_miss_read(s, 0, nb_bytes, miss);
			entry = skip_new(p, bytes, byte_idx, nb_bytes, miss, next);
		}
	} else {
		return false;
	}

	pctrie_slot_publish(slot, entry);
	pctrie_pool_retire(p, s);
	if (merged != NULL)
		pctrie_pool_retire(p, merged);

	return true;
}

/*
 * After a delete below it, give back to a slot at the given depth the shape
 * its routes call for. Return false when the slot keeps its node: the nodes
 * above it keep their shape too.
 */
static bool
slot_compact(struct pctrie_tbl *t, pctrie_slot_t *slot, unsigned int depth)
{
	uint64_t e = pctrie_load(slot);

	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP)
		return group_compact(&t->pool, slot, PCTRIE_PTR(e), depth);

	if (PCTRIE_IS_SKIP(e))
		return skip_compact(&t->pool, slot, PCTRIE_PTR(e), depth);

	return true;
}

/* A slot on the path of a delete, and its depth. */
struct path_slot {
	pctrie_slot_t *slot;
	unsigned int depth;
};

/*
 * Delete the route key/len. parent is the leaf of the longest remaining route
 * that covers it, or the leaf of the default next hop. The table holds the
 * route.
 */
void
pctrie_del(struct pctrie_tbl *t, const uint8_t *key, unsigned int len,
	   uint64_t parent)
{
	unsigned int nb_slots = 0, depth, nb_matched;
	struct path_slot path[PCTRIE_KEY_MAX + 1];
	pctrie_slot_t *slot;

	if (len <= t->root_bits) {
		leaf_write_root(t, key, len, parent);
		return;
	}

	slot = &t->root[pctrie_root_index(key, t->root_shift)];
	depth = t->root_bits;
	for (;;) {
		uint64_t e = pctrie_load(slot);

		path[nb_slots].slot = slot;
		path[nb_slots].depth = depth;
		nb_slots++;
		if (len == depth) {
			leaf_write(t, slot, depth, len, parent);
			break;
		}

		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			if (len < depth + PCTRIE_LEVEL_BITS) {
				leaf_write_group(t, g, key, len, depth, parent);
				break;
			}

			slot = &g->slots[key[depth / PCTRIE_LEVEL_BITS]];
			depth += PCTRIE_LEVEL_BITS;
		} else if (PCTRIE_IS_SKIP(e)) {
			struct pctrie_skip *s = PCTRIE_PTR(e);

			nb_matched = skip_matched_count(s, key, len, depth);
			if (len == depth + PCTRIE_LEVEL_BITS * nb_matched &&
			    nb_matched < s->hdr.nb_bytes) {
				/* the route ends between two bytes of the skip */
				leaf_write_skip(t, slot, s, depth, nb_matched, len, parent);
				break;
			}

			if (nb_matched < s->hdr.nb_bytes) {
				RTE_ASSERT(0);
				return;
			}

			slot = &s->next;
			depth += PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;
		} else {
			RTE_ASSERT(0);
			return;
		}
	}

	/* from the deepest slot up, while a node changes */
	while (nb_slots > 0) {
		nb_slots--;
		if (!slot_compact(t, path[nb_slots].slot, path[nb_slots].depth))
			break;
	}
}
