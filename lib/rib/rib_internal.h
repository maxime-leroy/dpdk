/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef RIB_INTERNAL_H
#define RIB_INTERNAL_H

#include <stdint.h>

#include <rte_compat.h>

struct rte_rib;

/* The depth of struct rte_rib_below and rte_rib6_below when no route is below the prefix. */
#define RIB_BELOW_NONE  (-1)

/* What rte_rib_get_below_path() tells about one prefix of an address. */
struct rte_rib_below {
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
	uint32_t ip;
};

/*
 * Tell about nb_prefixes prefixes of the address ip, ip/depth,
 * ip/(depth + step) and so on, in one walk of the tree: below[i] for the i-th
 * one. depth + step * (nb_prefixes - 1) is at most 32.
 */
__rte_internal
void
rte_rib_get_below_path(const struct rte_rib *rib, uint32_t ip, uint8_t depth,
		       uint8_t step, unsigned int nb_prefixes, struct rte_rib_below *below);

#endif /* RIB_INTERNAL_H */
