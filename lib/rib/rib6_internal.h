/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free Mobile
 */

#ifndef RIB6_INTERNAL_H
#define RIB6_INTERNAL_H

#include <stdbool.h>

#include <rte_compat.h>
#include <rte_ip6.h>

struct rte_rib6;
struct rte_rib6_node;

__rte_internal
bool
rte_rib6_node_has_children(const struct rte_rib6_node *node);

__rte_internal
struct rte_rib6_node *
rte_rib6_get_parent(const struct rte_rib6_node *node);

/*
 * Length of the longest prefix that the routes strictly longer than depth
 * within ip/depth have in common, or -1 if there is no such route. When rep
 * is not NULL, an address with that prefix is copied to it: it may be the
 * address of none of these routes.
 */
__rte_internal
int
rte_rib6_get_below(const struct rte_rib6 *rib, const struct rte_ipv6_addr *ip,
	uint8_t depth, struct rte_ipv6_addr *rep);

/* What rte_rib6_get_below_path() tells about one prefix of an address. */
struct rte_rib6_below {
	int len;	/* what rte_rib6_get_below() returns */
	bool route;	/* the prefix itself is a route */
	struct rte_ipv6_addr rep;	/* an address with that prefix, when len is not -1 */
};

/*
 * rte_rib6_get_below() in one walk of the tree for n prefixes of an address:
 * ip/depth, ip/(depth + step) and so on. below[i] is filled for the i-th one.
 */
__rte_internal
void
rte_rib6_get_below_path(const struct rte_rib6 *rib,
	const struct rte_ipv6_addr *ip, uint8_t depth, uint8_t step,
	unsigned int n, struct rte_rib6_below *below);

#endif /* RIB6_INTERNAL_H */
