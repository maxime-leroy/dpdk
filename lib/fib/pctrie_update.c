/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

#include <rte_common.h>
#include <rte_debug.h>

#include "pctrie.h"

#define GROUP_ENTRY(g)  ((uint64_t)(uintptr_t)(g) | PCTRIE_T_GROUP)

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
 * Writing a route in the slots it covers.
 */

/* Return the first index after the block of 1 << bits indexes that holds i. */
static inline uint32_t
block_end(uint32_t i, unsigned int bits)
{
	return (i | ((UINT32_C(1) << bits) - 1)) + 1;
}

/*
 * Write leaf, the leaf of a route of length len, in the slots first to
 * end - 1 of an array of slots and in all that is below them. Every leaf
 * found there is replaced unless it belongs to a route longer than len.
 *
 * The array has 1 << bits slots at the given depth, indexed by the last bits
 * of the key before that depth.
 *
 * A leaf of a route longer than len tells more: that route covers the block
 * of the slots of its prefix, where nothing belongs to the route of length
 * len. The block is stepped over at once.
 *
 * Each slot is written on its own: a lookup sees the old or the new leaf.
 */
static void
leaf_write_slots(pctrie_slot_t *slots, uint32_t first, uint32_t end, unsigned int depth,
		 unsigned int bits, int len, uint64_t leaf)
{
	uint32_t i = first;

	while (i < end) {
		uint64_t e = pctrie_load(&slots[i]);
		int owner_len;

		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			leaf_write_slots(g->slots, 0, RTE_DIM(g->slots), depth + PCTRIE_LEVEL_BITS,
					 PCTRIE_LEVEL_BITS, len, leaf);
			i++;
			continue;
		}

		owner_len = PCTRIE_LEAF_LEN(e);
		if (owner_len > len) {
			/* the route that owns the leaf covers the whole array */
			if (owner_len < (int)(depth - bits))
				break;

			i = block_end(i, depth - owner_len);
			continue;
		}

		pctrie_slot_publish(&slots[i], leaf);
		i++;
	}
}

static void
leaf_write(pctrie_slot_t *slot, unsigned int depth, int len, uint64_t leaf)
{
	leaf_write_slots(slot, 0, 1, depth, 0, len, leaf);
}

/*
 * Write a leaf in the slots of a group at the given depth that a route ending
 * inside its byte covers.
 */
static void
leaf_write_group(struct pctrie_group *g, const uint8_t *key, unsigned int len,
		 unsigned int depth, uint64_t leaf)
{
	unsigned int first = key[depth / PCTRIE_LEVEL_BITS];
	unsigned int end = first + (1u << (depth + PCTRIE_LEVEL_BITS - len));

	leaf_write_slots(g->slots, first, end, depth + PCTRIE_LEVEL_BITS, PCTRIE_LEVEL_BITS,
			 len, leaf);
}

/* Write a leaf in the root slots of a route no longer than the root bits. */
static void
leaf_write_root(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t leaf)
{
	uint32_t first = len != 0 ? pctrie_root_index(key, t->root_shift) : 0;

	leaf_write_slots(t->root, first, first + (UINT32_C(1) << (t->root_bits - len)),
			 t->root_bits, t->root_bits, len, leaf);
}

/*
 * Adding a route.
 */

/*
 * Build the entry of a slot at the given depth that only holds the route
 * key/len, longer than depth: a group for each key byte the route reads from
 * there on, each in the slot of the key byte in the group above. inherit is
 * the leaf of the addresses the route does not cover.
 */
static uint64_t
branch_new(struct pctrie_pool *p, const uint8_t *key, unsigned int len,
	   unsigned int depth, uint64_t inherit, uint64_t leaf)
{
	unsigned int byte_idx = (len - 1) / PCTRIE_LEVEL_BITS;
	struct pctrie_group *g;
	unsigned int first, i;

	/* the group of the last byte of the route: the slots it covers */
	g = group_new(p, inherit);
	first = key[byte_idx];
	for (i = first; i < first + (1u << (PCTRIE_LEVEL_BITS * (byte_idx + 1) - len)); i++)
		pctrie_slot_init(&g->slots[i], leaf);

	/* a group for each byte above, up to the byte at depth */
	while (byte_idx > depth / PCTRIE_LEVEL_BITS) {
		uint64_t below = GROUP_ENTRY(g);

		byte_idx--;
		g = group_new(p, inherit);
		pctrie_slot_init(&g->slots[key[byte_idx]], below);
	}

	return GROUP_ENTRY(g);
}

struct path_slot {
	pctrie_slot_t *slot;
	unsigned int depth;
};

/*
 * Walk down the path of the route key/len, longer than the root bits, and
 * fill path[] with its slots. The walk stops at the slot where the route ends,
 * at the slot of the group inside whose byte it ends, or at the first slot
 * without a node. Return the number of slots.
 */
static unsigned int
path_walk(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, struct path_slot *path)
{
	pctrie_slot_t *slot = &t->root[pctrie_root_index(key, t->root_shift)];
	unsigned int depth = t->root_bits;
	unsigned int nb_slots = 0;
	struct pctrie_group *g;
	uint64_t e;

	for (;;) {
		e = pctrie_load(slot);
		path[nb_slots].slot = slot;
		path[nb_slots].depth = depth;
		nb_slots++;
		if (len < depth + PCTRIE_LEVEL_BITS || PCTRIE_TAG(e) != PCTRIE_T_GROUP)
			break;

		g = PCTRIE_PTR(e);
		slot = &g->slots[key[depth / PCTRIE_LEVEL_BITS]];
		depth += PCTRIE_LEVEL_BITS;
	}

	return nb_slots;
}

/*
 * Write leaf where the walk of the route key/len stopped, when the route ends
 * there: at the slot, or inside the byte of its group. Return false when the
 * table has no node for the route below the slot.
 */
static bool
path_leaf_write(const struct path_slot *last, const uint8_t *key, unsigned int len,
		uint64_t leaf)
{
	uint64_t e = pctrie_load(last->slot);

	if (len == last->depth) {
		leaf_write(last->slot, last->depth, len, leaf);
		return true;
	}

	if (PCTRIE_TAG(e) != PCTRIE_T_GROUP)
		return false;

	leaf_write_group(PCTRIE_PTR(e), key, len, last->depth, leaf);
	return true;
}

/* Add the route key/len, or change its next hop: the pool owns its nodes. */
void
pctrie_add(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t nh)
{
	const uint64_t leaf = PCTRIE_LEAF(nh, len);
	struct path_slot path[PCTRIE_KEY_MAX + 1];
	const struct path_slot *last;
	unsigned int nb_slots;
	uint64_t e;

	if (len <= t->root_bits) {
		leaf_write_root(t, key, len, leaf);
		return;
	}

	nb_slots = path_walk(t, key, len, path);
	last = &path[nb_slots - 1];
	if (path_leaf_write(last, key, len, leaf))
		return;

	e = pctrie_load(last->slot);
	pctrie_slot_publish(last->slot, branch_new(&t->pool, key, len, last->depth, e, leaf));
}

/*
 * Deleting a route.
 */

/*
 * After a delete below it, remove the group of a slot at the given depth when
 * no route goes through it any more. Return false when the slot keeps its
 * group: the groups above it keep theirs too.
 */
static bool
slot_compact(struct pctrie_tbl *t, pctrie_slot_t *slot, unsigned int depth)
{
	uint64_t e = pctrie_load(slot);
	struct pctrie_group *g;
	unsigned int i;

	if (PCTRIE_TAG(e) != PCTRIE_T_GROUP)
		return true;

	g = PCTRIE_PTR(e);
	for (i = 0; i < RTE_DIM(g->slots); i++)
		if (pctrie_slot_is_branch(pctrie_load(&g->slots[i]), depth))
			return false;

	/* every slot holds the same inherited leaf */
	pctrie_slot_publish(slot, pctrie_load(&g->slots[0]));
	pctrie_pool_retire(&t->pool, g);
	return true;
}

/* Compact the slots of a path, from the deepest one up, while a group disappears. */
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
	if (!path_leaf_write(last, key, len, parent)) {
		RTE_ASSERT(0);
		return;
	}

	/* a longer route keeps the group of the slot: the groups above keep their shape */
	if (len == last->depth && PCTRIE_TAG(e) == PCTRIE_T_GROUP)
		return;

	path_compact(t, path, nb_slots);
}
