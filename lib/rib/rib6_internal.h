/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free Mobile
 */

#ifndef RIB6_INTERNAL_H
#define RIB6_INTERNAL_H

#include <stdbool.h>

#include <rte_compat.h>
#include <rte_ip6.h>

#include "rib_internal.h"

struct rte_rib6;
struct rte_rib6_node;

__rte_internal
bool
rte_rib6_node_has_children(const struct rte_rib6_node *node);

__rte_internal
struct rte_rib6_node *
rte_rib6_get_parent(const struct rte_rib6_node *node);

/* What rte_rib6_get_below_path() tells about one prefix of an address. */
struct rte_rib6_below {
	/*
	 * Depth of the longest prefix that the routes strictly longer than the
	 * prefix, within it, have in common, or RIB_BELOW_NONE if there is no
	 * such route.
	 */
	int depth;
	/*
	 * An address with that common prefix, when depth is not RIB_BELOW_NONE:
	 * it may be the address of none of the routes.
	 */
	struct rte_ipv6_addr ip;
};

/*
 * Tell about nb_prefixes prefixes of the address ip, ip/depth,
 * ip/(depth + step) and so on, in one walk of the tree: below[i] for the i-th
 * one. depth + step * (nb_prefixes - 1) is at most 128.
 */
__rte_internal
void
rte_rib6_get_below_path(const struct rte_rib6 *rib,
			const struct rte_ipv6_addr *ip, uint8_t depth, uint8_t step,
			unsigned int nb_prefixes, struct rte_rib6_below *below);

#endif /* RIB6_INTERNAL_H */
