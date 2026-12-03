/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef RIB_INTERNAL_H
#define RIB_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

#include <rte_compat.h>

struct rte_rib;

/*
 * Length of the longest prefix that the routes strictly longer than depth
 * within ip/depth have in common, or -1 if there is no such route. When rep
 * is not NULL, an address with that prefix is copied to it: it may be the
 * address of none of these routes.
 */
__rte_internal
int
rte_rib_get_below(const struct rte_rib *rib, uint32_t ip, uint8_t depth,
	uint32_t *rep);

/* What rte_rib_get_below_path() tells about one prefix of an address. */
struct rte_rib_below {
	int len;	/* what rte_rib_get_below() returns */
	bool route;	/* the prefix itself is a route */
	uint32_t rep;	/* an address with that prefix, when len is not -1 */
};

/*
 * rte_rib_get_below() in one walk of the tree for n prefixes of an address:
 * ip/depth, ip/(depth + step) and so on. below[i] is filled for the i-th one.
 */
__rte_internal
void
rte_rib_get_below_path(const struct rte_rib *rib, uint32_t ip, uint8_t depth,
	uint8_t step, unsigned int n, struct rte_rib_below *below);

#endif /* RIB_INTERNAL_H */
