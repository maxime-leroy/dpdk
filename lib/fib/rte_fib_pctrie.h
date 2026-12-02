/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef _RTE_FIB_PCTRIE_H_
#define _RTE_FIB_PCTRIE_H_

/**
 * @file
 *
 * Configuration of the path-compressed trie FIB types
 * (RTE_FIB_PCTRIE and RTE_FIB6_PCTRIE).
 *
 * Lookups may run while such a FIB is updated only if an RCU QSBR variable
 * is attached to it with rte_fib_rcu_qsbr_add() or rte_fib6_rcu_qsbr_add():
 * without one, a node removed by an update may be free again at once.
 * An update may wait for the readers, whatever the RCU mode: the thread that
 * updates a FIB must not be an online reader of its RCU QSBR variable.
 *
 * The nodes of a FIB come from a pool, either private to the FIB, or of type
 * RTE_FIB_POOL_PCTRIE and shared by any number of IPv4 and IPv6 FIBs
 * (see rte_fib_pool.h).
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Smallest limit of the memory of a pool of path-compressed trie nodes. */
#define RTE_FIB_PCTRIE_MIN_SIZE (128 * 1024)

struct rte_fib_pool;

/**
 * @warning
 * @b EXPERIMENTAL: this structure may change without prior notice.
 *
 * Configuration of a FIB of type RTE_FIB_PCTRIE or RTE_FIB6_PCTRIE.
 * A NULL configuration gives the defaults: a private pool with no limit
 * and the default root size.
 */
struct rte_fib_pctrie_conf {
	/**
	 * Most memory of the private pool of the FIB in bytes, at least
	 * RTE_FIB_PCTRIE_MIN_SIZE, or 0 for no limit. Must be 0 with a shared
	 * pool. The root array is not part of it.
	 */
	size_t max_size;
	/** No flag is defined yet: must be 0. */
	uint32_t flags;
	/**
	 * Number of address bits that index the root array: 8, 16 or 24, or 0
	 * for the default, 24. The root array takes
	 * 8 << root_bits bytes; a larger root saves node reads on lookup.
	 */
	uint8_t root_bits;
	/**
	 * Pool of type RTE_FIB_POOL_PCTRIE shared with other FIBs, or NULL
	 * for a pool private to the FIB.
	 */
	struct rte_fib_pool *pool;
};

#ifdef __cplusplus
}
#endif

#endif /* _RTE_FIB_PCTRIE_H_ */
