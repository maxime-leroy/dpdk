/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <limits.h>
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
	void *node;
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

/* The covering route of a route, the longest one shorter than it. */
static bool
rib_parent(const struct rib *r, void *node, struct route *parent)
{
	void *p = r->v6 == NULL ? (void *)rte_rib_lookup_parent(node) :
		  (void *)rte_rib6_lookup_parent(node);

	if (p == NULL)
		return false;

	rib_route(r, p, parent);

	return true;
}

/* The route of the RIB after last, or its first route. */
static void *
rib_next(const struct rib *r, void *last)
{
	if (r->v6 == NULL)
		return rte_rib_get_nxt(r->v4, 0, 0, last, RTE_RIB_GET_NXT_ALL);

	return rte_rib6_get_nxt(r->v6, &(struct rte_ipv6_addr){0}, 0, last,
				RTE_RIB6_GET_NXT_ALL);
}

/* The routes covered by a route and by no other route between: its children. */
static void *
rib_next_child(const struct rib *r, const struct route *rt, void *last)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL)
		return rte_rib_get_nxt(r->v4, key_to_ip4(rt->key), rt->len, last,
				       RTE_RIB_GET_NXT_COVER);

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

/* The slots of a route of length len: those on its path from the root. */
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
 * group. Else the slot is part of a skip, and starts one when it is a root
 * slot or when the slot above is not part of a skip. The common prefix of the
 * routes below a slot, read from the RIB, tells all.
 * Adding or deleting a route only changes the slots on its path and the slots
 * that followed them in a skip.
 */

/*
 * Count the skips that the route key/len starts off its path, with below[]
 * read from the RIB without the route.
 *
 * When the routes below a slot of the path all share the next byte, the slot
 * is part of a skip. If the route ends inside that byte, or has another
 * value for it, the slot becomes a group and the skip is cut there: the slot
 * after it, on the path of the other routes, starts a skip of its own when
 * those routes share the byte after too.
 */
static int64_t
cut_skips_count(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
		unsigned int len, const struct path_below *below)
{
	unsigned int depth = t->root_bits;
	struct path_below next;
	int64_t nb_skips = 0;
	unsigned int i;

	for (i = 0; depth < len; i++, depth += PCTRIE_LEVEL_BITS) {
		const uint8_t *below_key = below[i].key;

		if (below[i].len < (int)depth + PCTRIE_LEVEL_BITS)
			continue;

		if (len >= depth + PCTRIE_LEVEL_BITS &&
		    below_key[depth / PCTRIE_LEVEL_BITS] == key[depth / PCTRIE_LEVEL_BITS])
			continue;

		rib_path(r, below_key, depth + PCTRIE_LEVEL_BITS, 1, &next);
		if (next.len >= (int)depth + 2 * PCTRIE_LEVEL_BITS)
			nb_skips++;
	}

	return nb_skips;
}

/*
 * The node the i-th slot of a path, at that depth, starts: a group, a skip, or
 * PCTRIE_NB_KINDS for a leaf or a slot inside a skip.
 */
static unsigned int
path_slot_kind(const struct path_below *below, unsigned int i, unsigned int depth)
{
	if (below[i].len < (int)depth + PCTRIE_LEVEL_BITS)
		return PCTRIE_K_GROUP;

	/* below the root or a group */
	if (i == 0 || below[i - 1].len < (int)depth)
		return PCTRIE_K_SKIP;

	return PCTRIE_NB_KINDS;
}

/* Count in nb_nodes[] the nodes of the nb_slots slots of a path. */
static void
count_slots(const struct pctrie_tbl *t, const struct path_below *below, unsigned int nb_slots,
	    int64_t nb_nodes[PCTRIE_NB_KINDS])
{
	unsigned int depth = t->root_bits;
	unsigned int i, kind;

	memset(nb_nodes, 0, PCTRIE_NB_KINDS * sizeof(*nb_nodes));
	for (i = 0; i < nb_slots && below[i].len >= 0; i++, depth += PCTRIE_LEVEL_BITS) {
		kind = path_slot_kind(below, i, depth);
		if (kind != PCTRIE_NB_KINDS)
			nb_nodes[kind]++;
	}
}

/*
 * The number of leading bits that a and b share, at most max. Their first
 * from bits, a multiple of 8, are known to be the same.
 */
static unsigned int
common_bits(const uint8_t *a, const uint8_t *b, unsigned int from, unsigned int max)
{
	unsigned int n, nb_same;
	uint8_t x;

	for (n = from; n < max; n += PCTRIE_LEVEL_BITS) {
		x = a[n / PCTRIE_LEVEL_BITS] ^ b[n / PCTRIE_LEVEL_BITS];
		if (x != 0) {
			/* the bits shared in this byte: the leading zeroes of x, a byte */
			nb_same = rte_clz32(x) - (32 - CHAR_BIT);
			return RTE_MIN(n + nb_same, max);
		}
	}

	return max;
}

/*
 * Turn below[], read from a RIB without the route key/len, into what the RIB
 * tells with it: the route is within the slots above its end, where it only
 * shortens the prefix that the routes below have in common.
 */
static void
path_add_route(const struct pctrie_tbl *t, const uint8_t *key, unsigned int len,
	       unsigned int nb_slots, struct path_below *below)
{
	unsigned int depth = t->root_bits;
	unsigned int i;

	for (i = 0; i < nb_slots; i++, depth += PCTRIE_LEVEL_BITS) {
		if (below[i].len < 0) {
			below[i].len = len;
			memcpy(below[i].key, key, sizeof(below[i].key));
		} else {
			below[i].len = common_bits(key, below[i].key, depth,
						   RTE_MIN(len, (unsigned int)below[i].len));
		}
	}
}

/*
 * Count the nodes of the slots on the path of the route key/len, the i-th one
 * at depth root_bits + 8 * i, in one walk of a RIB that does not hold the
 * route: in nb_without[] with the routes of the RIB, counting out the skips
 * the route would start off its path, and in nb_with[] with the route too.
 */
static void
count_path_nodes(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
		 unsigned int len, int64_t nb_without[PCTRIE_NB_KINDS],
		 int64_t nb_with[PCTRIE_NB_KINDS])
{
	unsigned int nb_slots = path_slot_count(t, len);
	struct path_below below[PCTRIE_KEY_MAX];

	rib_path(r, key, t->root_bits, nb_slots, below);
	count_slots(t, below, nb_slots, nb_without);
	nb_without[PCTRIE_K_SKIP] -= cut_skips_count(t, r, key, len, below);
	path_add_route(t, key, len, nb_slots, below);
	count_slots(t, below, nb_slots, nb_with);
}

/*
 * The length of a route that can end inside a skip: whole bytes, below the
 * root, above a full key.
 */
static bool
is_inner_len(const struct pctrie_tbl *t, unsigned int len)
{
	return len > t->root_bits && len < PCTRIE_LEVEL_BITS * t->key_len &&
	       len % PCTRIE_LEVEL_BITS == 0;
}

/*
 * A route that can end inside a skip: of a length is_inner_len() accepts,
 * with longer routes below it. A wide skip holds at least one such end.
 */
static bool
is_inner_end(const struct pctrie_tbl *t, const struct rib *r, const struct route *rt)
{
	return is_inner_len(t, rt->len) && rib_next_child(r, rt, NULL) != NULL;
}

/*
 * The inner ends there are with the route rt of the RIB and not without it:
 * the route, and its parent when rt is all the parent has below it.
 */
static uint64_t
inner_ends_count(const struct pctrie_tbl *t, const struct rib *r, const struct route *rt)
{
	void *child = rib_next_child(r, rt, NULL);
	uint64_t nb = is_inner_len(t, rt->len) && child != NULL;
	struct route parent;

	if (child == NULL && rib_parent(r, rt->node, &parent) && is_inner_len(t, parent.len) &&
	    rib_next_child(r, &parent, NULL) == rt->node &&
	    rib_next_child(r, &parent, rt->node) == NULL)
		nb++;

	return nb;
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
			kind = path_slot_kind(below, i, depth);
			if (kind != PCTRIE_NB_KINDS)
				nb_nodes[kind]++;
		}
	}
}

/* The nodes of all the routes of a table went from nodes_before to nodes_after. */
static void
all_nodes_update(struct pctrie_tbl *t, const int64_t nodes_before[PCTRIE_NB_KINDS],
		 const int64_t nodes_after[PCTRIE_NB_KINDS])
{
	unsigned int kind;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		t->pool.counts[kind].nb_all += nodes_after[kind] - nodes_before[kind];
}

/*
 * Hiding.
 */

/* The route that covers the children of a route: PCTRIE_NO_ROUTE for none. */
struct cover {
	int len;
	uint64_t nh;
};

/* A route of next hop nh below the cover is hidden. */
static bool
is_hidden(const struct pctrie_tbl *t, const struct cover *cover, uint64_t nh)
{
	return t->hide && cover->len != PCTRIE_NO_ROUTE && cover->nh == nh;
}

/* The cover of a route: its parent in the RIB. */
static struct cover
route_parent(const struct rib *r, const struct route *rt)
{
	struct cover cover = { .len = PCTRIE_NO_ROUTE };
	struct route parent;

	if (rib_parent(r, rt->node, &parent)) {
		cover.len = parent.len;
		cover.nh = parent.nh;
	}

	return cover;
}

/* The leaf of the first visible route above a route, or of the default. */
static uint64_t
visible_leaf_above(const struct pctrie_tbl *t, const struct rib *r,
		   const struct route *rt)
{
	struct route parent, grandparent;

	if (!rib_parent(r, rt->node, &parent))
		return PCTRIE_LEAF(t->def_nh, PCTRIE_NO_ROUTE);

	/* a hidden route has the next hop of the route above it */
	while (t->hide && rib_parent(r, parent.node, &grandparent) &&
	       grandparent.nh == parent.nh)
		parent = grandparent;

	return PCTRIE_LEAF(parent.nh, parent.len);
}

/*
 * The children of a route are covered by before, then by after. Write the
 * children it stops hiding. This is done before the change itself, while the
 * lookups still find their next hop above them, so that it changes nothing
 * for them. Return how many children it starts hiding.
 */
static uint32_t
children_show(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	      const struct cover *before, const struct cover *after)
{
	bool was_hidden, now_hidden;
	uint32_t nb_to_hide = 0;
	struct route child;
	void *node;

	/* a host route has no children */
	if (!t->hide || rt->len == PCTRIE_LEVEL_BITS * t->key_len)
		return 0;

	for (node = rib_next_child(r, rt, NULL); node != NULL;
	     node = rib_next_child(r, rt, node)) {
		rib_route(r, node, &child);
		was_hidden = is_hidden(t, before, child.nh);
		now_hidden = is_hidden(t, after, child.nh);
		if (was_hidden && !now_hidden)
			pctrie_add(t, child.key, child.len, child.nh);
		else if (!was_hidden && now_hidden)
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
	      const struct cover *before, const struct cover *after, uint64_t leaf,
	      uint32_t nb_to_hide)
{
	struct route child;
	void *node;

	if (nb_to_hide == 0)
		return;

	for (node = rib_next_child(r, rt, NULL); node != NULL && nb_to_hide > 0;
	     node = rib_next_child(r, rt, node)) {
		rib_route(r, node, &child);
		if (!is_hidden(t, before, child.nh) && is_hidden(t, after, child.nh)) {
			pctrie_del(t, child.key, child.len, leaf);
			nb_to_hide--;
		}
	}
}

/* Change the next hop of a route of the RIB. */
static void
route_change(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	     uint64_t nh)
{
	const struct cover old_self = { .len = rt->len, .nh = rt->nh };
	const struct cover new_self = { .len = rt->len, .nh = nh };
	const struct cover cover = route_parent(r, rt);
	bool was_hidden = is_hidden(t, &cover, rt->nh);
	bool now_hidden = is_hidden(t, &cover, nh);
	uint32_t nb_to_hide;
	uint64_t leaf;

	nb_to_hide = children_show(t, r, rt, &old_self, &new_self);
	rib_set_nh(r, rt->node, nh);
	leaf = now_hidden ? visible_leaf_above(t, r, rt) : PCTRIE_LEAF(nh, rt->len);
	if (!now_hidden)
		pctrie_add(t, rt->key, rt->len, nh);
	else if (!was_hidden)
		pctrie_del(t, rt->key, rt->len, leaf);

	children_hide(t, r, rt, &old_self, &new_self, leaf, nb_to_hide);
}

/*
 * Add a route to the RIB, or change its next hop. Only the RIB and the pool
 * can fail, before the table changes.
 */
static int
route_add(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len, uint64_t nh)
{
	int64_t nodes_before[PCTRIE_NB_KINDS], nodes_after[PCTRIE_NB_KINDS];
	const struct cover self = { .len = len, .nh = nh };
	uint64_t nb_inner_ends;
	uint32_t nb_to_hide;
	struct cover cover;
	struct route rt;
	void *node;
	int ret;

	node = rib_find(r, key, len);
	if (node != NULL) {
		rib_route(r, node, &rt);
		if (rt.nh != nh)
			route_change(t, r, &rt, nh);

		return 0;
	}

	count_path_nodes(t, r, key, len, nodes_before, nodes_after);
	node = rib_insert(r, key, len, nh);
	if (node == NULL)
		return -rte_errno;

	all_nodes_update(t, nodes_before, nodes_after);
	rib_route(r, node, &rt);
	nb_inner_ends = inner_ends_count(t, r, &rt);
	t->pool.nb_inner_ends += nb_inner_ends;

	/* own the nodes this route may take one day, visible or not */
	if (path_slot_count(t, len) != 0) {
		ret = pctrie_pool_reserve(&t->pool);
		if (ret != 0) {
			t->pool.nb_inner_ends -= nb_inner_ends;
			all_nodes_update(t, nodes_after, nodes_before);
			rib_remove(r, key, len);
			return ret;
		}
	}

	/* a hidden route changes neither the table nor what its children show */
	cover = route_parent(r, &rt);
	if (is_hidden(t, &cover, nh))
		return 0;

	nb_to_hide = children_show(t, r, &rt, &cover, &self);
	pctrie_add(t, key, len, nh);
	children_hide(t, r, &rt, &cover, &self, PCTRIE_LEAF(nh, len), nb_to_hide);

	return 0;
}

/* Delete a route from the RIB. Only a route that the RIB lacks fails. */
static int
route_del(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len)
{
	int64_t nodes_before[PCTRIE_NB_KINDS], nodes_after[PCTRIE_NB_KINDS];
	struct cover cover, self;
	uint64_t nb_inner_ends;
	uint32_t nb_to_hide;
	struct route rt;
	uint64_t leaf;
	void *node;

	node = rib_find(r, key, len);
	if (node == NULL)
		return -ENOENT;

	rib_route(r, node, &rt);
	/* a hidden route changes neither the table nor what its children show */
	cover = route_parent(r, &rt);
	if (!is_hidden(t, &cover, rt.nh)) {
		self.len = rt.len;
		self.nh = rt.nh;
		leaf = visible_leaf_above(t, r, &rt);
		nb_to_hide = children_show(t, r, &rt, &self, &cover);
		pctrie_del(t, key, len, leaf);
		children_hide(t, r, &rt, &self, &cover, leaf, nb_to_hide);
	}

	nb_inner_ends = inner_ends_count(t, r, &rt);
	rib_remove(r, key, len);
	count_path_nodes(t, r, key, len, nodes_after, nodes_before);
	all_nodes_update(t, nodes_before, nodes_after);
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
