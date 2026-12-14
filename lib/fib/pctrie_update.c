/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_common.h>
#include <rte_debug.h>

#include "pctrie.h"

#define GROUP_ENTRY(g)  ((uint64_t)(uintptr_t)(g) | PCTRIE_T_GROUP)

static inline uint64_t
skip_entry(const struct pctrie_skip *s)
{
	unsigned int end = s->hdr.start + s->hdr.nb_bytes;
	uint64_t byte, tag;

	byte = (uint64_t)(end & PCTRIE_BYTE_MASK) << PCTRIE_BYTE_SHIFT;
	tag = pctrie_node_kind(s) == PCTRIE_K_WIDE_SKIP ? PCTRIE_T_WIDE_SKIP : PCTRIE_T_SKIP;

	return (uint64_t)(uintptr_t)s | byte | tag;
}

/* Return the key bytes skipped by a skip that starts at key byte byte_idx. */
static inline const uint8_t *
skip_bytes(const struct pctrie_skip *s, unsigned int byte_idx)
{
	return (const uint8_t *)s->pattern + byte_idx;
}

/* Take a group and fill its slots with the entry fill. */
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
 * Build a skip over the nb_bytes key bytes found at bytes, which sit at key
 * byte byte_idx, and return its entry. A key that first differs at the i-th of
 * them gets miss[i], a key that matches gets next. The skip is wide unless all
 * its miss leaves are the same.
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

	RTE_ASSERT(nb_bytes >= PCTRIE_SKIP_MIN_BYTES && byte_idx + nb_bytes <= PCTRIE_KEY_MAX);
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

/* Build a group with one branch: the slot of byte holds e, the others the leaf fill. */
static uint64_t
group_single(struct pctrie_pool *p, uint8_t byte, uint64_t fill, uint64_t e)
{
	struct pctrie_group *g = group_new(p, fill);

	pctrie_slot_init(&g->slots[byte], e);

	return GROUP_ENTRY(g);
}

static_assert(PCTRIE_SKIP_MIN_BYTES == 2, "a chain shorter than a skip is one group");

/*
 * Build the chain of the nb_bytes key bytes found at bytes, at key byte
 * byte_idx, that all the routes below have in common: a skip, or a group with
 * one branch for a single byte. A key that first differs at the i-th byte gets
 * miss[i], a key that matches them all gets next.
 */
static uint64_t
chain_new(struct pctrie_pool *p, const uint8_t *bytes, unsigned int byte_idx,
	  unsigned int nb_bytes, const uint64_t *miss, uint64_t next)
{
	RTE_ASSERT(nb_bytes != 0);
	if (nb_bytes == 1)
		return group_single(p, bytes[0], miss[0], next);

	return skip_new(p, bytes, byte_idx, nb_bytes, miss, next);
}

/*
 * Count the branches of the group g of a slot at the given depth: 0, 1, or 2
 * for several. *branch is the key byte of the first one.
 */
static unsigned int
group_branch_count(const struct pctrie_group *g, unsigned int depth, unsigned int *branch)
{
	unsigned int nb_branches = 0, i;

	for (i = 0; i < RTE_DIM(g->slots); i++) {
		if (!pctrie_slot_is_branch(pctrie_load(&g->slots[i]), depth))
			continue;

		nb_branches++;
		if (nb_branches == 2)
			break;

		*branch = i;
	}

	return nb_branches;
}

/*
 * Writing a route in the slots it covers.
 */

/* Return the first index after the block of 1 << bits indexes that holds i. */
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
 * Build what the route key/len takes below its whole bytes: its leaf, or a
 * group when it ends inside a byte. inherit is the leaf of the addresses the
 * route does not cover.
 */
static uint64_t
tail_new(struct pctrie_pool *p, const uint8_t *key, unsigned int len, uint64_t inherit,
	 uint64_t leaf)
{
	unsigned int first, end, i;
	struct pctrie_group *g;

	if (len % PCTRIE_LEVEL_BITS == 0)
		return leaf;

	first = key[len / PCTRIE_LEVEL_BITS];
	end = first + (1u << (PCTRIE_LEVEL_BITS - len % PCTRIE_LEVEL_BITS));
	g = group_new(p, inherit);
	for (i = first; i < end; i++)
		pctrie_slot_init(&g->slots[i], leaf);

	return GROUP_ENTRY(g);
}

/*
 * Build the entry of a slot at the given depth that only holds the route
 * key/len, longer than depth: a chain over its whole bytes, then a group when
 * it ends inside a byte. inherit is the leaf of the addresses the route does
 * not cover.
 */
static uint64_t
branch_new(struct pctrie_pool *p, const uint8_t *key, unsigned int len,
	   unsigned int depth, uint64_t inherit, uint64_t leaf)
{
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	unsigned int nb_bytes = len / PCTRIE_LEVEL_BITS - byte_idx;
	uint64_t below = tail_new(p, key, len, inherit, leaf);
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	unsigned int i;

	if (nb_bytes == 0)
		return below;

	for (i = 0; i < nb_bytes; i++)
		miss[i] = inherit;

	return chain_new(p, key + byte_idx, byte_idx, nb_bytes, miss, below);
}

/* Count the leading bytes of a skip at the given depth that the route key/len follows. */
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

/*
 * Split the skip s of *slot. The route key/len follows its first nb_matched
 * bytes, then leaves it at the split byte, inside which it ends or which it
 * does not follow. The skip becomes a chain over the matched bytes if any, a
 * group for the split byte and a chain over the bytes after it if any.
 */
static void
skip_split(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
	   const uint8_t *key, unsigned int len, unsigned int nb_matched, uint64_t leaf)
{
	unsigned int nb_rest = s->hdr.nb_bytes - nb_matched - 1;
	const uint8_t *bytes = skip_bytes(s, s->hdr.start);
	unsigned int split_idx = s->hdr.start + nb_matched;
	unsigned int end = PCTRIE_LEVEL_BITS * (split_idx + 1);
	uint8_t old_byte = bytes[nb_matched];
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	struct pctrie_pool *p = &t->pool;
	struct pctrie_group *g;
	bool covered = false;
	uint64_t e, next;

	pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss);
	if (len < end) {
		/* the route ends inside the split byte: the group of the slots it covers */
		g = PCTRIE_PTR(tail_new(p, key, len, miss[nb_matched], leaf));
		/* a leaf holds the length of its route: no other route has this one */
		covered = pctrie_load(&g->slots[old_byte]) == leaf;
	} else {
		g = group_new(p, miss[nb_matched]);
		e = branch_new(p, key, len, end, miss[nb_matched], leaf);
		pctrie_slot_init(&g->slots[key[split_idx]], e);
	}

	/* the old path: the bytes of s after the split byte, or what s led to */
	next = pctrie_load(&s->next);
	if (nb_rest != 0)
		next = chain_new(p, bytes + nb_matched + 1, split_idx + 1, nb_rest,
				 miss + nb_matched + 1, next);

	pctrie_slot_init(&g->slots[old_byte], next);
	/* the route also covers the old path: what the shorter routes held below it */
	if (covered)
		leaf_write(t, &g->slots[old_byte], end, len, leaf);

	e = GROUP_ENTRY(g);
	if (nb_matched != 0)
		e = chain_new(p, bytes, s->hdr.start, nb_matched, miss, e);

	pctrie_slot_publish(slot, e);
	pctrie_pool_retire(p, s);
}

/*
 * Extend the skip s of *slot. The route key/len follows all its bytes and goes
 * further than the leaf it led to. The new skip also covers the whole bytes of
 * the route; a group follows when the route ends inside a byte.
 */
static void
skip_extend(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
	    const uint8_t *key, unsigned int len, uint64_t leaf)
{
	unsigned int nb_bytes = len / PCTRIE_LEVEL_BITS - s->hdr.start;
	uint64_t inherit = pctrie_load(&s->next);
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	struct pctrie_pool *p = &t->pool;
	unsigned int i;
	uint64_t e;

	e = tail_new(p, key, len, inherit, leaf);
	if (nb_bytes == s->hdr.nb_bytes) {
		/* no whole byte more: the group of the byte the route ends in */
		pctrie_slot_publish(&s->next, e);
		return;
	}

	/* a key that differs at a new byte gets what s led to */
	pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss);
	for (i = s->hdr.nb_bytes; i < nb_bytes; i++)
		miss[i] = inherit;

	e = skip_new(p, key + s->hdr.start, s->hdr.start, nb_bytes, miss, e);
	pctrie_slot_publish(slot, e);
	pctrie_pool_retire(p, s);
}

struct path_slot {
	pctrie_slot_t *slot;
	unsigned int depth;
};

/*
 * Give the route key/len, longer than depth, its first node in *slot, at that
 * depth, which holds the leaf inherit. parent is the slot of the group that
 * *slot is in, or NULL when the node above is not a group. When the only
 * branch of that group leads to *slot, its byte and the whole bytes of the
 * route make one chain: a skip replaces the group.
 */
static void
leaf_branch(struct pctrie_tbl *t, pctrie_slot_t *parent, pctrie_slot_t *slot,
	    const uint8_t *key, unsigned int len, unsigned int depth, uint64_t inherit,
	    uint64_t leaf)
{
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	unsigned int nb_bytes = len / PCTRIE_LEVEL_BITS - byte_idx;
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	struct pctrie_pool *p = &t->pool;
	struct pctrie_group *g;
	unsigned int branch, i;
	uint64_t e;

	/* *slot is a branch of its group only if a route ends right at it */
	if (parent != NULL && nb_bytes != 0 && PCTRIE_LEAF_LEN(inherit) == (int)depth) {
		g = PCTRIE_PTR(pctrie_load(parent));
		if (group_branch_count(g, depth - PCTRIE_LEVEL_BITS, &branch) == 1) {
			RTE_ASSERT(branch == key[byte_idx - 1]);
			miss[0] = pctrie_load(&g->slots[branch ^ 1]);
			for (i = 1; i <= nb_bytes; i++)
				miss[i] = inherit;

			e = skip_new(p, key + byte_idx - 1, byte_idx - 1, nb_bytes + 1, miss,
				     tail_new(p, key, len, inherit, leaf));
			pctrie_slot_publish(parent, e);
			pctrie_pool_retire(p, g);
			return;
		}
	}

	pctrie_slot_publish(slot, branch_new(p, key, len, depth, inherit, leaf));
}

/*
 * Walk down the path of the route key/len, longer than the root bits, and
 * fill path[] with its slots. The walk stops at the slot where the route ends,
 * at the slot of the group inside whose byte it ends, at the slot of a skip it
 * does not follow to its end, or at the first slot without a node. Return the
 * number of slots.
 */
static unsigned int
path_walk(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, struct path_slot *path)
{
	pctrie_slot_t *slot = &t->root[pctrie_root_index(key, t->root_shift)];
	unsigned int depth = t->root_bits;
	unsigned int nb_slots = 0;
	struct pctrie_group *g;
	struct pctrie_skip *s;
	uint64_t e;

	for (;;) {
		e = pctrie_load(slot);
		path[nb_slots].slot = slot;
		path[nb_slots].depth = depth;
		nb_slots++;
		if (len < depth + PCTRIE_LEVEL_BITS || PCTRIE_TAG(e) == PCTRIE_T_LEAF)
			break;

		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			g = PCTRIE_PTR(e);
			slot = &g->slots[key[depth / PCTRIE_LEVEL_BITS]];
			depth += PCTRIE_LEVEL_BITS;
			continue;
		}

		s = PCTRIE_PTR(e);
		if (skip_matched_count(s, key, len, depth) < s->hdr.nb_bytes)
			break;

		slot = &s->next;
		depth += PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;
	}

	return nb_slots;
}

/*
 * Write leaf where the walk of the route key/len stopped, when the route ends
 * there: at the slot, inside the byte of its group, or between two bytes of
 * its skip. Return false when the table has no node for the route below the
 * slot.
 */
static bool
path_leaf_write(struct pctrie_tbl *t, const struct path_slot *last, const uint8_t *key,
		unsigned int len, uint64_t leaf)
{
	uint64_t e = pctrie_load(last->slot);
	unsigned int nb_matched;
	struct pctrie_skip *s;

	if (len == last->depth) {
		leaf_write(t, last->slot, last->depth, len, leaf);
		return true;
	}

	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		leaf_write_group(t, PCTRIE_PTR(e), key, len, last->depth, leaf);
		return true;
	}

	if (!PCTRIE_IS_SKIP(e))
		return false;

	s = PCTRIE_PTR(e);
	nb_matched = skip_matched_count(s, key, len, last->depth);
	if (len != last->depth + PCTRIE_LEVEL_BITS * nb_matched)
		return false;

	leaf_write_skip(t, last->slot, s, last->depth, nb_matched, len, leaf);
	return true;
}

/* Add the route key/len, or change its next hop: the pool owns its nodes. */
void
pctrie_add(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t nh)
{
	const uint64_t leaf = PCTRIE_LEAF(nh, len);
	struct path_slot path[PCTRIE_KEY_MAX + 1];
	const struct path_slot *last, *above;
	unsigned int nb_slots, nb_matched;
	pctrie_slot_t *parent = NULL;
	struct pctrie_skip *s;
	uint64_t e;

	if (len <= t->root_bits) {
		leaf_write_root(t, key, len, leaf);
		return;
	}

	nb_slots = path_walk(t, key, len, path);
	last = &path[nb_slots - 1];
	if (path_leaf_write(t, last, key, len, leaf))
		return;

	e = pctrie_load(last->slot);
	if (PCTRIE_IS_SKIP(e)) {
		s = PCTRIE_PTR(e);
		nb_matched = skip_matched_count(s, key, len, last->depth);
		skip_split(t, last->slot, s, key, len, nb_matched, leaf);
		return;
	}

	if (nb_slots > 1) {
		above = last - 1;
		if (PCTRIE_IS_SKIP(pctrie_load(above->slot))) {
			s = PCTRIE_PTR(pctrie_load(above->slot));
			skip_extend(t, above->slot, s, key, len, leaf);
			return;
		}

		parent = above->slot;
	}

	leaf_branch(t, parent, last->slot, key, len, last->depth, e, leaf);
}

/*
 * Deleting a route.
 */

/*
 * Fold skips and single-branch groups into one chain after deletion.
 * Return true if the parent may also need compaction.
 */
static bool
slot_compact(struct pctrie_tbl *t, pctrie_slot_t *slot, unsigned int depth)
{
	unsigned int nb_bytes = 0, nb_nodes = 0, end = depth, nb_branches, branch, i;
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	uint64_t head = pctrie_load(slot), e = head;
	struct pctrie_pool *p = &t->pool;
	uint64_t miss[PCTRIE_KEY_MAX];
	uint8_t bytes[PCTRIE_KEY_MAX];
	void *nodes[PCTRIE_KEY_MAX];
	struct pctrie_group *g;
	struct pctrie_skip *s;
	int last;

	if (PCTRIE_TAG(e) == PCTRIE_T_LEAF)
		return true;

	for (;;) {
		if (PCTRIE_IS_SKIP(e)) {
			s = PCTRIE_PTR(e);
			memcpy(bytes + nb_bytes, skip_bytes(s, end / PCTRIE_LEVEL_BITS),
			       s->hdr.nb_bytes);
			pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss + nb_bytes);
			nb_bytes += s->hdr.nb_bytes;
			end += PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;
			nodes[nb_nodes++] = s;
			e = pctrie_load(&s->next);
		} else if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			g = PCTRIE_PTR(e);
			nb_branches = group_branch_count(g, end, &branch);
			if (nb_branches != 1 && nb_nodes != 0)
				break;

			if (nb_branches > 1)
				return false;

			if (nb_branches == 0) {
				/* every slot holds the same inherited leaf */
				pctrie_slot_publish(slot, pctrie_load(&g->slots[0]));
				pctrie_pool_retire(p, g);
				return true;
			}

			bytes[nb_bytes] = branch;
			/* any other slot holds the inherited leaf */
			miss[nb_bytes] = pctrie_load(&g->slots[branch ^ 1]);
			nb_bytes++;
			end += PCTRIE_LEVEL_BITS;
			nodes[nb_nodes++] = g;
			e = pctrie_load(&g->slots[branch]);
		} else {
			break;
		}
	}

	/* Trim the chain to the longest remaining prefix. */
	if (PCTRIE_TAG(e) == PCTRIE_T_LEAF && PCTRIE_LEAF_LEN(e) < (int)end) {
		last = PCTRIE_LEAF_LEN(e);
		nb_bytes = last > (int)depth ? (last - depth) / PCTRIE_LEVEL_BITS : 0;
	} else if (nb_nodes == 1) {
		/* Only a group can still merge with its parent. */
		return PCTRIE_TAG(head) == PCTRIE_T_GROUP;
	}

	e = nb_bytes == 0 ? miss[0] : chain_new(p, bytes, byte_idx, nb_bytes, miss, e);
	pctrie_slot_publish(slot, e);
	for (i = 0; i < nb_nodes; i++)
		pctrie_pool_retire(p, nodes[i]);

	return true;
}

/* Compact the slots of a path, from the deepest one up, while a node changes. */
static void
path_compact(struct pctrie_tbl *t, const struct path_slot *path, unsigned int nb_slots)
{
	while (nb_slots > 0) {
		nb_slots--;
		if (!slot_compact(t, path[nb_slots].slot, path[nb_slots].depth))
			break;
	}
}

/*
 * Delete the route key/len. parent is the leaf of the longest remaining route
 * that covers it, or the leaf of the default next hop. The table holds the
 * route.
 */
void
pctrie_del(struct pctrie_tbl *t, const uint8_t *key, unsigned int len,
	   uint64_t parent)
{
	struct path_slot path[PCTRIE_KEY_MAX + 1];
	const struct path_slot *last;
	unsigned int nb_slots;
	uint64_t e;

	if (len <= t->root_bits) {
		leaf_write_root(t, key, len, parent);
		return;
	}

	nb_slots = path_walk(t, key, len, path);
	last = &path[nb_slots - 1];
	e = pctrie_load(last->slot);
	if (!path_leaf_write(t, last, key, len, parent)) {
		RTE_ASSERT(0);
		return;
	}

	/* a longer route keeps the node of the slot: the nodes above keep their shape */
	if (PCTRIE_IS_SKIP(e) || (len == last->depth && PCTRIE_TAG(e) == PCTRIE_T_GROUP))
		return;

	path_compact(t, path, nb_slots);
}
