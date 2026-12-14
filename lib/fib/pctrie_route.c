/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <eal_export.h>
#include <rte_common.h>
#include <rte_debug.h>
#include <rte_errno.h>

#include <rib6_internal.h>
#include <rib_internal.h>
#include <rte_fib.h>
#include <rte_fib6.h>
#include <rte_rib.h>
#include <rte_rib6.h>

#include "pctrie.h"

/*
 * Routes.
 *
 * The RIB of the FIB holds all the routes. A route that has the next hop of
 * its covering route is hidden: it is not written to the table, since the
 * lookups find that next hop above it. The table holds the visible routes.
 */

/* The RIB of a FIB, used through keys of address bytes in network order. */
struct rib {
	struct rte_rib *v4;
	struct rte_rib6 *v6;
};

struct route {
	void *node;     /* NULL: no route */
	uint8_t key[PCTRIE_KEY_MAX];
	uint8_t len;
	uint64_t nh;
};

static uint32_t
key_to_ip4(const uint8_t *key)
{
	uint32_t be;

	memcpy(&be, key, sizeof(be));
	return rte_be_to_cpu_32(be);
}

static void
rib_route(const struct rib *r, void *node, struct route *rt)
{
	memset(rt, 0, sizeof(*rt));
	rt->node = node;
	if (r->v6 != NULL) {
		struct rte_ipv6_addr ip;

		rte_rib6_get_ip(node, &ip);
		memcpy(rt->key, ip.a, sizeof(ip.a));
		rte_rib6_get_depth(node, &rt->len);
		rte_rib6_get_nh(node, &rt->nh);
	} else {
		uint32_t ip;

		rte_rib_get_ip(node, &ip);
		pctrie_key_from_ip4(rt->key, rte_cpu_to_be_32(ip));
		rte_rib_get_depth(node, &rt->len);
		rte_rib_get_nh(node, &rt->nh);
	}
}

static void *
rib_find(const struct rib *r, const uint8_t *key, unsigned int len)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL)
		return rte_rib_lookup_exact(r->v4, key_to_ip4(key), len);

	memcpy(ip.a, key, sizeof(ip.a));

	return rte_rib6_lookup_exact(r->v6, &ip, len);
}

static void *
rib_insert(const struct rib *r, const uint8_t *key, uint8_t len, uint64_t nh)
{
	struct rte_ipv6_addr ip;
	void *node;

	if (r->v6 == NULL) {
		node = rte_rib_insert(r->v4, key_to_ip4(key), len);
		if (node != NULL)
			rte_rib_set_nh(node, nh);

		return node;
	}

	memcpy(ip.a, key, sizeof(ip.a));
	node = rte_rib6_insert(r->v6, &ip, len);
	if (node != NULL)
		rte_rib6_set_nh(node, nh);

	return node;
}

static void
rib_remove(const struct rib *r, const uint8_t *key, uint8_t len)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL) {
		rte_rib_remove(r->v4, key_to_ip4(key), len);
		return;
	}

	memcpy(ip.a, key, sizeof(ip.a));
	rte_rib6_remove(r->v6, &ip, len);
}

static void
rib_set_nh(const struct rib *r, void *node, uint64_t nh)
{
	if (r->v6 == NULL)
		rte_rib_set_nh(node, nh);
	else
		rte_rib6_set_nh(node, nh);
}

static bool
rib_parent(const struct rib *r, void *node, struct route *parent)
{
	void *p = r->v6 == NULL ? (void *)rte_rib_lookup_parent(node) :
		  (void *)rte_rib6_lookup_parent(node);

	if (p == NULL) {
		parent->node = NULL;
		return false;
	}

	rib_route(r, p, parent);

	return true;
}

static void *
rib_next(const struct rib *r, void *last)
{
	if (r->v6 == NULL)
		return rte_rib_get_nxt(r->v4, 0, 0, last, RTE_RIB_GET_NXT_ALL);

	return rte_rib6_get_nxt(r->v6, &(struct rte_ipv6_addr){0}, 0, last,
				RTE_RIB6_GET_NXT_ALL);
}

/*
 * Walk the children of a route: the routes it covers with no other route
 * between. Return the one after last, or the first one.
 */
static void *
rib_next_child(const struct rib *r, const struct route *rt, void *last)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL)
		return rte_rib_get_nxt(r->v4, key_to_ip4(rt->key), rt->len, last,
				       RTE_RIB_GET_NXT_COVER);

	/* a node without children: no walk from the root of the RIB to find none */
	if (last == NULL && !rte_rib6_node_has_children(rt->node))
		return NULL;

	memcpy(ip.a, rt->key, sizeof(ip.a));

	return rte_rib6_get_nxt(r->v6, &ip, rt->len, last, RTE_RIB6_GET_NXT_COVER);
}

/* What the RIB tells about one slot on the path of a key. */
struct path_below {
	/*
	 * Length of the common prefix of the routes strictly longer than the
	 * depth of the slot, within it, or -1 for none.
	 */
	int len;
	uint8_t key[PCTRIE_KEY_MAX];    /* a key with that common prefix, when len is not -1 */
};

/* Count the slots on the path of a route of length len, below the root. */
static unsigned int
path_slot_count(const struct pctrie_tbl *t, unsigned int len)
{
	if (len <= t->root_bits)
		return 0;

	return RTE_DIV_ROUND_UP(len - t->root_bits, PCTRIE_LEVEL_BITS);
}

/* Ask the RIB about nb_slots slots on the path of a key from depth on, in one walk. */
static void
rib_path(const struct rib *r, const uint8_t *key, unsigned int depth, unsigned int nb_slots,
	 struct path_below *below)
{
	struct rte_rib6_below below6[PCTRIE_KEY_MAX];
	struct rte_rib_below below4[PCTRIE_KEY_MAX];
	struct rte_ipv6_addr ip;
	unsigned int i;

	if (r->v6 == NULL) {
		rte_rib_get_below_path(r->v4, key_to_ip4(key), depth, PCTRIE_LEVEL_BITS, nb_slots,
				       below4);
		for (i = 0; i < nb_slots; i++) {
			below[i].len = below4[i].depth;
			if (below4[i].depth != RIB_BELOW_NONE)
				pctrie_key_from_ip4(below[i].key, rte_cpu_to_be_32(below4[i].ip));
		}

		return;
	}

	memcpy(ip.a, key, sizeof(ip.a));
	rte_rib6_get_below_path(r->v6, &ip, depth, PCTRIE_LEVEL_BITS, nb_slots, below6);
	for (i = 0; i < nb_slots; i++) {
		below[i].len = below6[i].depth;
		if (below6[i].depth != RIB_BELOW_NONE)
			memcpy(below[i].key, below6[i].ip.a, sizeof(below6[i].ip.a));
	}
}

/*
 * Counting the nodes of the table that would hold all the routes.
 *
 * Take the routes within a slot that are strictly longer than its depth (a
 * multiple of 8, from the root bits on). With none, the slot is a leaf. If
 * they do not all share the next byte, or one ends inside it, the slot is a
 * group. Else the slot is part of a chain, and starts one when it is a root
 * slot or when the slot above is not part of a chain. A chain of at least
 * PCTRIE_SKIP_MIN_BYTES slots is a skip, a shorter one a group with one
 * branch. The common prefix of the routes below a slot, read from the RIB,
 * tells all.
 * Adding or deleting a route only changes the slots on its path and the slots
 * that followed them in a chain.
 */

/* The counts below take a chain shorter than a skip for one slot. */
static_assert(PCTRIE_SKIP_MIN_BYTES == 2, "count the groups of the chains of two slots and more");

/*
 * Tell whether the slot at the given depth is part of a chain: the routes
 * below it share their next byte.
 */
static bool
is_chained(const struct path_below *below, unsigned int depth)
{
	return below->len >= (int)depth + PCTRIE_LEVEL_BITS;
}

/*
 * Tell whether the chain that the slot at the given depth is part of goes on
 * in the slot after it, which the routes below reach by below->key. When their
 * common prefix goes past the next byte, none of them ends at that byte: the
 * slot after holds the same routes, and the prefix tells. Else the RIB is
 * asked.
 */
static bool
is_chained_after(const struct rib *r, const struct path_below *below, unsigned int depth)
{
	unsigned int next_depth = depth + PCTRIE_LEVEL_BITS;
	struct path_below next;

	if (below->len > (int)next_depth)
		return is_chained(below, next_depth);

	rib_path(r, below->key, next_depth, 1, &next);

	return is_chained(&next, next_depth);
}

/*
 * Return the kind of the node that the i-th slot of the path of a key, at that
 * depth, starts: a group, a skip, or PCTRIE_NB_KINDS for a leaf or a slot
 * inside a skip. The path has nb_slots slots. The chain that the slot starts
 * goes on in the next slot of the path, or off the path, where the RIB tells:
 * below the last slot, or when the key leaves the chain at this slot.
 */
static unsigned int
path_slot_kind(const struct rib *r, const struct path_below *below, unsigned int nb_slots,
	       const uint8_t *key, unsigned int i, unsigned int depth)
{
	unsigned int byte_idx = depth / PCTRIE_LEVEL_BITS;
	bool after;

	if (!is_chained(&below[i], depth))
		return PCTRIE_K_GROUP;

	/* inside a chain: below a slot that is part of it */
	if (i != 0 && below[i - 1].len >= (int)depth)
		return PCTRIE_NB_KINDS;

	/* a key with a slot after this one has its whole byte: it may follow the chain */
	if (i + 1 < nb_slots && key[byte_idx] == below[i].key[byte_idx])
		after = is_chained(&below[i + 1], depth + PCTRIE_LEVEL_BITS);
	else
		after = is_chained_after(r, &below[i], depth);

	return after ? PCTRIE_K_SKIP : PCTRIE_K_GROUP;
}

static void
count_slots(const struct pctrie_tbl *t, const struct rib *r, const struct path_below *below,
	    unsigned int nb_slots, const uint8_t *key, int64_t nb_nodes[PCTRIE_NB_KINDS])
{
	unsigned int depth = t->root_bits;
	unsigned int i, kind;

	memset(nb_nodes, 0, PCTRIE_NB_KINDS * sizeof(*nb_nodes));
	for (i = 0; i < nb_slots && below[i].len >= 0; i++, depth += PCTRIE_LEVEL_BITS) {
		kind = path_slot_kind(r, below, nb_slots, key, i, depth);
		if (kind != PCTRIE_NB_KINDS)
			nb_nodes[kind]++;
	}
}

/*
 * Turn below[], read from a RIB without the route key/len, into what counts
 * with it: for the kind of its node, a slot only tells whether the routes
 * below it share their next byte.
 *
 * The route changes that for one slot at most: the slot of a chain where it
 * ends inside the shared byte, or has another value for it, becomes a group,
 * and the path of the route is empty after it. The chain is cut there: the
 * slot after it, on the path of the other routes, starts a chain of its own
 * when those routes share the byte after too. Return the kind of the node
 * that slot starts, PCTRIE_NB_KINDS for none.
 */
static unsigned int
path_add_route(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	       unsigned int len, unsigned int nb_slots, struct path_below *below)
{
	unsigned int depth = t->root_bits, cut_kind = PCTRIE_NB_KINDS;
	unsigned int i, byte_idx;
	struct path_below next;

	for (i = 0; i < nb_slots; i++, depth += PCTRIE_LEVEL_BITS) {
		byte_idx = depth / PCTRIE_LEVEL_BITS;
		if (below[i].len < 0) {
			below[i].len = len;
			memcpy(below[i].key, key, sizeof(below[i].key));
			continue;
		}

		/* a group stays a group, and a chain the route follows stays a chain */
		if (!is_chained(&below[i], depth) ||
		    (len >= depth + PCTRIE_LEVEL_BITS && key[byte_idx] == below[i].key[byte_idx]))
			continue;

		RTE_ASSERT(i + 1 == nb_slots || below[i + 1].len < 0);
		below[i].len = depth;
		rib_path(r, below[i].key, depth + PCTRIE_LEVEL_BITS, 1, &next);
		if (is_chained(&next, depth + PCTRIE_LEVEL_BITS))
			cut_kind = is_chained_after(r, &next, depth + PCTRIE_LEVEL_BITS) ?
				   PCTRIE_K_SKIP : PCTRIE_K_GROUP;
	}

	return cut_kind;
}

/*
 * Count in nb_more[] the nodes that the route key/len adds to the table of
 * all the routes, in one walk of a RIB that does not hold the route: those of
 * the slots of its path, the i-th one at depth root_bits + 8 * i, with the
 * route and without it, and the node it starts off its path when it cuts a
 * chain.
 */
static void
count_path_nodes(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
		 unsigned int len, int64_t nb_more[PCTRIE_NB_KINDS])
{
	int64_t nb_without[PCTRIE_NB_KINDS], nb_with[PCTRIE_NB_KINDS];
	unsigned int nb_slots = path_slot_count(t, len);
	struct path_below below[PCTRIE_KEY_MAX];
	unsigned int cut_kind, kind;

	rib_path(r, key, t->root_bits, nb_slots, below);
	count_slots(t, r, below, nb_slots, key, nb_without);
	cut_kind = path_add_route(t, r, key, len, nb_slots, below);
	count_slots(t, r, below, nb_slots, key, nb_with);
	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		nb_more[kind] = nb_with[kind] - nb_without[kind];

	if (cut_kind != PCTRIE_NB_KINDS)
		nb_more[cut_kind]++;
}

/*
 * Tell whether a route of that length can end inside a skip: whole bytes,
 * below the root, short of a full key.
 */
static bool
is_inner_len(const struct pctrie_tbl *t, unsigned int len)
{
	return len > t->root_bits && len < PCTRIE_LEVEL_BITS * t->key_len &&
	       len % PCTRIE_LEVEL_BITS == 0;
}

/*
 * Tell whether a route can end inside a skip: its length fits and longer
 * routes are below it. A wide skip holds at least one such end.
 */
static bool
is_inner_end(const struct pctrie_tbl *t, const struct rib *r, const struct route *rt)
{
	return is_inner_len(t, rt->len) && rib_next_child(r, rt, NULL) != NULL;
}

/*
 * Count the inner ends that the route rt of the RIB brings: itself when it has
 * routes below it, else its parent when rt is all the parent has below it.
 */
static uint64_t
inner_ends_count(const struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
		 const struct route *parent)
{
	if (rt->len != PCTRIE_LEVEL_BITS * t->key_len && rib_next_child(r, rt, NULL) != NULL)
		return is_inner_len(t, rt->len);

	return parent->node != NULL && is_inner_len(t, parent->len) &&
	       rib_next_child(r, parent, NULL) == rt->node &&
	       rib_next_child(r, parent, rt->node) == NULL;
}

/*
 * Count again from the RIB the nodes of the table of all the routes. The RIB
 * gives its routes in the order of their prefixes: the routes that go through
 * a slot follow each other, and the slot is counted once.
 */
static void
all_nodes_recount(const struct pctrie_tbl *t, const struct rib *r,
		  int64_t nb_nodes[PCTRIE_NB_KINDS], uint64_t *nb_inner_ends)
{
	/* the key of the route that last counted the i-th slot of a path */
	uint8_t last[PCTRIE_KEY_MAX][PCTRIE_KEY_MAX];
	bool counted[PCTRIE_KEY_MAX] = { false };
	struct path_below below[PCTRIE_KEY_MAX];
	unsigned int i, depth, kind, nb_slots;
	struct route rt;
	void *node;

	memset(nb_nodes, 0, PCTRIE_NB_KINDS * sizeof(*nb_nodes));
	*nb_inner_ends = 0;
	for (node = rib_next(r, NULL); node != NULL; node = rib_next(r, node)) {
		rib_route(r, node, &rt);
		*nb_inner_ends += is_inner_end(t, r, &rt);
		nb_slots = path_slot_count(t, rt.len);
		rib_path(r, rt.key, t->root_bits, nb_slots, below);
		depth = t->root_bits;
		for (i = 0; i < nb_slots && below[i].len >= 0; i++, depth += PCTRIE_LEVEL_BITS) {
			if (counted[i] && memcmp(last[i], rt.key, depth / PCTRIE_LEVEL_BITS) == 0)
				continue;

			counted[i] = true;
			memcpy(last[i], rt.key, depth / PCTRIE_LEVEL_BITS);
			kind = path_slot_kind(r, below, nb_slots, rt.key, i, depth);
			if (kind != PCTRIE_NB_KINDS)
				nb_nodes[kind]++;
		}
	}
}

/* The table of all the routes gets the nodes of a route (sign 1) or loses them (-1). */
static void
all_nodes_update(struct pctrie_tbl *t, const int64_t nb_more[PCTRIE_NB_KINDS], int sign)
{
	unsigned int kind;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		t->pool.counts[kind].nb_all += sign * nb_more[kind];
}

/*
 * Hiding.
 */

/* Tell whether a route of next hop nh is hidden by its cover, if it has one. */
static bool
is_hidden(const struct pctrie_tbl *t, const struct route *cover, uint64_t nh)
{
	return t->hide && cover->node != NULL && cover->nh == nh;
}

/* Return the leaf of the first visible route from the parent of a route up, or of the default. */
static uint64_t
visible_leaf(const struct pctrie_tbl *t, const struct rib *r, const struct route *parent)
{
	struct route visible, above;

	if (parent->node == NULL)
		return PCTRIE_LEAF(t->def_nh, PCTRIE_NO_ROUTE);

	/* a hidden route has the next hop of the route above it */
	visible = *parent;
	while (t->hide && rib_parent(r, visible.node, &above) && above.nh == visible.nh)
		visible = above;

	return PCTRIE_LEAF(visible.nh, visible.len);
}

/*
 * The children of a route are covered by before, then by after. Write the
 * children it stops hiding. This is done before the change itself, while the
 * lookups still find their next hop above them, so that it changes nothing
 * for them. Return how many children it starts hiding.
 */
static uint32_t
children_show(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	      const struct route *before, const struct route *after)
{
	uint32_t nb_to_hide = 0;
	struct route child;
	void *node;

	/* a host route has no children */
	if (!t->hide || rt->len == PCTRIE_LEVEL_BITS * t->key_len)
		return 0;

	/* the callers leave out the changes that keep the next hop of the cover */
	RTE_ASSERT(before->node == NULL || after->node == NULL || before->nh != after->nh);
	for (node = rib_next_child(r, rt, NULL); node != NULL;
	     node = rib_next_child(r, rt, node)) {
		rib_route(r, node, &child);
		if (is_hidden(t, before, child.nh))
			pctrie_add(t, child.key, child.len, child.nh);
		else if (is_hidden(t, after, child.nh))
			nb_to_hide++;
	}

	return nb_to_hide;
}

/*
 * Remove the children it starts hiding, after the change, once the lookups
 * find their next hop above them: leaf is the leaf of that route above. The
 * walk stops once nb_to_hide children are removed.
 */
static void
children_hide(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	      const struct route *after, uint64_t leaf, uint32_t nb_to_hide)
{
	struct route child;
	void *node;

	if (nb_to_hide == 0)
		return;

	for (node = rib_next_child(r, rt, NULL); node != NULL;
	     node = rib_next_child(r, rt, node)) {
		rib_route(r, node, &child);
		/* a child it hides was visible: no child is hidden before and after */
		if (!is_hidden(t, after, child.nh))
			continue;

		pctrie_del(t, child.key, child.len, leaf);
		nb_to_hide--;
		if (nb_to_hide == 0)
			break;
	}
}

static void
route_change(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	     uint64_t nh)
{
	struct route changed = *rt;
	struct route parent;
	uint32_t nb_to_hide;
	uint64_t leaf;

	changed.nh = nh;
	nb_to_hide = children_show(t, r, rt, rt, &changed);
	rib_set_nh(r, rt->node, nh);
	rib_parent(r, rt->node, &parent);
	if (is_hidden(t, &parent, nh)) {
		/* the next hop changes: the old one was not the one of the cover */
		leaf = visible_leaf(t, r, &parent);
		pctrie_del(t, rt->key, rt->len, leaf);
	} else {
		leaf = PCTRIE_LEAF(nh, rt->len);
		pctrie_add(t, rt->key, rt->len, nh);
	}

	children_hide(t, r, rt, &changed, leaf, nb_to_hide);
}

/*
 * Add a route to the RIB, or change its next hop. Only the RIB and the pool
 * can fail, before the table changes.
 */
static int
route_add(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len, uint64_t nh)
{
	int64_t nb_more[PCTRIE_NB_KINDS];
	struct route rt, parent;
	uint64_t nb_inner_ends;
	uint32_t nb_to_hide;
	void *node;
	int ret;

	node = rib_find(r, key, len);
	if (node != NULL) {
		rib_route(r, node, &rt);
		if (rt.nh != nh)
			route_change(t, r, &rt, nh);

		return 0;
	}

	count_path_nodes(t, r, key, len, nb_more);
	node = rib_insert(r, key, len, nh);
	if (node == NULL)
		return -rte_errno;

	all_nodes_update(t, nb_more, 1);
	rib_route(r, node, &rt);
	rib_parent(r, node, &parent);
	nb_inner_ends = inner_ends_count(t, r, &rt, &parent);
	t->pool.nb_inner_ends += nb_inner_ends;

	/* own the nodes this route may take one day, visible or not */
	if (path_slot_count(t, len) != 0) {
		ret = pctrie_pool_reserve(&t->pool);
		if (ret != 0) {
			t->pool.nb_inner_ends -= nb_inner_ends;
			all_nodes_update(t, nb_more, -1);
			rib_remove(r, key, len);
			return ret;
		}
	}

	/* a hidden route changes neither the table nor what its children show */
	if (is_hidden(t, &parent, nh))
		return 0;

	nb_to_hide = children_show(t, r, &rt, &parent, &rt);
	pctrie_add(t, key, len, nh);
	children_hide(t, r, &rt, &rt, PCTRIE_LEAF(nh, len), nb_to_hide);

	return 0;
}

/* Delete a route from the RIB. Only a route that the RIB lacks fails. */
static int
route_del(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len)
{
	int64_t nb_more[PCTRIE_NB_KINDS];
	struct route rt, parent;
	uint64_t nb_inner_ends;
	uint32_t nb_to_hide;
	uint64_t leaf;
	void *node;

	node = rib_find(r, key, len);
	if (node == NULL)
		return -ENOENT;

	rib_route(r, node, &rt);
	/* a hidden route changes neither the table nor what its children show */
	rib_parent(r, node, &parent);
	if (!is_hidden(t, &parent, rt.nh)) {
		leaf = visible_leaf(t, r, &parent);
		nb_to_hide = children_show(t, r, &rt, &rt, &parent);
		pctrie_del(t, key, len, leaf);
		children_hide(t, r, &rt, &parent, leaf, nb_to_hide);
	}

	nb_inner_ends = inner_ends_count(t, r, &rt, &parent);
	rib_remove(r, key, len);
	count_path_nodes(t, r, key, len, nb_more);
	all_nodes_update(t, nb_more, -1);
	t->pool.nb_inner_ends -= nb_inner_ends;

	return 0;
}

/*
 * Apply one update. The nodes it removed wait for the lookups together,
 * and are free when it returns if no lookup is declared or if the FIB waits
 * for its lookups. Those of earlier updates are taken back once their
 * lookups are done.
 */
static int
route_update(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	     uint8_t len, bool add, uint64_t nh)
{
	int ret;

	pctrie_pool_update_begin(&t->pool);

	if (add)
		ret = route_add(t, r, key, len, nh);
	else
		ret = route_del(t, r, key, len);

	pctrie_pool_update_end(&t->pool);

	return ret;
}

int
pctrie4_modify(struct rte_fib *fib, uint32_t ip, uint8_t depth,
	       uint64_t next_hop, int op)
{
	uint8_t key[PCTRIE_KEY_MAX];
	struct rib r = { 0 };
	struct pctrie_tbl *t;

	if (fib == NULL || depth > RTE_FIB_MAXDEPTH)
		return -EINVAL;

	t = rte_fib_get_dp(fib);
	r.v4 = rte_fib_get_rib(fib);
	RTE_ASSERT(t != NULL && r.v4 != NULL);
	pctrie_key_from_ip4(key, rte_cpu_to_be_32(ip & rte_rib_depth_to_mask(depth)));

	switch (op) {
	case RTE_FIB_ADD:
		if (next_hop > PCTRIE_MAX_NH)
			return -EINVAL;

		return route_update(t, &r, key, depth, true, next_hop);
	case RTE_FIB_DEL:
		return route_update(t, &r, key, depth, false, 0);
	}

	return -EINVAL;
}

int
pctrie6_modify(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	       uint8_t depth, uint64_t next_hop, int op)
{
	struct rte_ipv6_addr key;
	struct rib r = { 0 };
	struct pctrie_tbl *t;

	if (fib == NULL || ip == NULL || depth > RTE_IPV6_MAX_DEPTH)
		return -EINVAL;

	t = rte_fib6_get_dp(fib);
	r.v6 = rte_fib6_get_rib(fib);
	RTE_ASSERT(t != NULL && r.v6 != NULL);
	key = *ip;
	rte_ipv6_addr_mask(&key, depth);

	switch (op) {
	case RTE_FIB6_ADD:
		if (next_hop > PCTRIE_MAX_NH)
			return -EINVAL;

		return route_update(t, &r, key.a, depth, true, next_hop);
	case RTE_FIB6_DEL:
		return route_update(t, &r, key.a, depth, false, 0);
	}

	return -EINVAL;
}

/* Audit a table, with the counts of the nodes of all the routes recounted from the RIB. */
static int
route_audit(const struct pctrie_tbl *t, const struct rib *r, struct pctrie_audit *res)
{
	int64_t nb_all[PCTRIE_NB_KINDS];
	uint64_t nb_inner_ends;

	all_nodes_recount(t, r, nb_all, &nb_inner_ends);

	return pctrie_table_audit(t, nb_all, nb_inner_ends, res);
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_fib_pctrie_audit)
int
rte_fib_pctrie_audit(struct rte_fib *fib, struct pctrie_audit *res)
{
	struct rib r = { .v4 = rte_fib_get_rib(fib) };

	return route_audit(rte_fib_get_dp(fib), &r, res);
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_fib6_pctrie_audit)
int
rte_fib6_pctrie_audit(struct rte_fib6 *fib, struct pctrie_audit *res)
{
	struct rib r = { .v6 = rte_fib6_get_rib(fib) };

	return route_audit(rte_fib6_get_dp(fib), &r, res);
}
