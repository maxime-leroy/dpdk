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
 * The RIB of the FIB holds the routes of the table.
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

static void *
rib_next(const struct rib *r, void *last)
{
	if (r->v6 == NULL)
		return rte_rib_get_nxt(r->v4, 0, 0, last, RTE_RIB_GET_NXT_ALL);

	return rte_rib6_get_nxt(r->v6, &(struct rte_ipv6_addr){0}, 0, last,
				RTE_RIB6_GET_NXT_ALL);
}

/* What the RIB tells about one slot on the path of a key. */
struct path_below {
	/*
	 * Length of the common prefix of the routes strictly longer than the
	 * depth of the slot, within it, or -1 for none.
	 */
	int len;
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
		for (i = 0; i < nb_slots; i++)
			below[i].len = below4[i].depth;

		return;
	}

	memcpy(ip.a, key, sizeof(ip.a));
	rte_rib6_get_below_path(r->v6, &ip, depth, PCTRIE_LEVEL_BITS, nb_slots, below6);
	for (i = 0; i < nb_slots; i++)
		below[i].len = below6[i].depth;
}

/*
 * Counting the nodes of the table from the RIB, before an update writes it:
 * the pool then owns the nodes the update takes, and its writes never fail.
 *
 * Take the routes within a slot that are strictly longer than its depth (a
 * multiple of 8, from the root bits on). With none, the slot is a leaf, else
 * a group. Adding or deleting a route only changes the slots on its path.
 */

/*
 * Count in nb_more[] the nodes that the route key/len adds to the table of
 * all the routes, in one walk of a RIB that does not hold the route: a group
 * for each slot of its path, the i-th one at depth root_bits + 8 * i, that no
 * route of the RIB goes through.
 */
static void
count_path_nodes(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
		 unsigned int len, int64_t nb_more[PCTRIE_NB_KINDS])
{
	unsigned int nb_slots = path_slot_count(t, len);
	struct path_below below[PCTRIE_KEY_MAX];
	unsigned int i;

	memset(nb_more, 0, PCTRIE_NB_KINDS * sizeof(*nb_more));
	rib_path(r, key, t->root_bits, nb_slots, below);
	for (i = 0; i < nb_slots; i++)
		nb_more[PCTRIE_K_GROUP] += below[i].len < 0;
}

/*
 * Count again from the RIB the nodes of the table of all the routes: every
 * slot on the path of a route is a group. The RIB gives its routes in the
 * order of their prefixes: the routes that go through a slot follow each
 * other, and the slot is counted once.
 */
static void
all_nodes_recount(const struct pctrie_tbl *t, const struct rib *r,
		  int64_t nb_nodes[PCTRIE_NB_KINDS])
{
	/* the key of the route that last counted the i-th slot of a path */
	uint8_t last[PCTRIE_KEY_MAX][PCTRIE_KEY_MAX];
	bool counted[PCTRIE_KEY_MAX] = { false };
	unsigned int i, depth, nb_slots;
	struct route rt;
	void *node;

	memset(nb_nodes, 0, PCTRIE_NB_KINDS * sizeof(*nb_nodes));
	for (node = rib_next(r, NULL); node != NULL; node = rib_next(r, node)) {
		rib_route(r, node, &rt);
		nb_slots = path_slot_count(t, rt.len);
		depth = t->root_bits;
		for (i = 0; i < nb_slots; i++, depth += PCTRIE_LEVEL_BITS) {
			if (counted[i] && memcmp(last[i], rt.key, depth / PCTRIE_LEVEL_BITS) == 0)
				continue;

			counted[i] = true;
			memcpy(last[i], rt.key, depth / PCTRIE_LEVEL_BITS);
			nb_nodes[PCTRIE_K_GROUP]++;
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

/* Return the leaf of the route above a route, or of the default. */
static uint64_t
leaf_above(const struct pctrie_tbl *t, const struct rib *r, const struct route *rt)
{
	struct route parent;

	if (!rib_parent(r, rt->node, &parent))
		return PCTRIE_LEAF(t->def_nh, PCTRIE_NO_ROUTE);

	return PCTRIE_LEAF(parent.nh, parent.len);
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
	struct route rt;
	void *node;
	int ret;

	node = rib_find(r, key, len);
	if (node != NULL) {
		rib_route(r, node, &rt);
		if (rt.nh != nh) {
			rib_set_nh(r, node, nh);
			pctrie_add(t, key, len, nh);
		}

		return 0;
	}

	count_path_nodes(t, r, key, len, nb_more);
	node = rib_insert(r, key, len, nh);
	if (node == NULL)
		return -rte_errno;

	all_nodes_update(t, nb_more, 1);

	/* own the nodes of the route */
	if (path_slot_count(t, len) != 0) {
		ret = pctrie_pool_reserve(&t->pool);
		if (ret != 0) {
			all_nodes_update(t, nb_more, -1);
			rib_remove(r, key, len);
			return ret;
		}
	}

	pctrie_add(t, key, len, nh);

	return 0;
}

/* Delete a route from the RIB. Only a route that the RIB lacks fails. */
static int
route_del(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len)
{
	int64_t nb_more[PCTRIE_NB_KINDS];
	struct route rt;
	void *node;

	node = rib_find(r, key, len);
	if (node == NULL)
		return -ENOENT;

	rib_route(r, node, &rt);
	pctrie_del(t, key, len, leaf_above(t, r, &rt));

	rib_remove(r, key, len);
	count_path_nodes(t, r, key, len, nb_more);
	all_nodes_update(t, nb_more, -1);

	return 0;
}

/* Apply one update. */
static int
route_update(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	     uint8_t len, bool add, uint64_t nh)
{
	if (add)
		return route_add(t, r, key, len, nh);

	return route_del(t, r, key, len);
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

	all_nodes_recount(t, r, nb_all);

	return pctrie_table_audit(t, nb_all, res);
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
