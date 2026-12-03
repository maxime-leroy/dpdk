/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef _RTE_FIB_POOL_H_
#define _RTE_FIB_POOL_H_

/**
 * @file
 *
 * Memory pool shared by FIBs.
 *
 * A pool holds the nodes of the dataplane of one or more IPv4 and IPv6 FIBs.
 * Its type tells which FIB types can use it: a FIB refuses a pool of another
 * type.
 *
 * A pool has no lock. The application serializes the calls that create,
 * free, update or attach an RCU QSBR variable to any FIB sharing a pool,
 * and the calls on the pool itself. Lookups need no lock.
 *
 * The FIBs sharing a pool take one RCU QSBR variable, until the last of them
 * is freed: attaching another one fails with -EINVAL.
 */

#include <stddef.h>
#include <stdint.h>

#include <rte_compat.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rte_fib_pool;

/**
 * @warning
 * @b EXPERIMENTAL: this enum may change without prior notice.
 *
 * Type of a pool.
 */
enum rte_fib_pool_type {
	/** Nodes of RTE_FIB_PCTRIE and RTE_FIB6_PCTRIE FIBs, see rte_fib_pctrie.h. */
	RTE_FIB_POOL_PCTRIE,
};

/**
 * @warning
 * @b EXPERIMENTAL: this structure may change without prior notice.
 *
 * Configuration of a pool.
 */
struct rte_fib_pool_conf {
	/** Type of the pool. */
	enum rte_fib_pool_type type;
	/**
	 * Most memory the pool may take in bytes, or 0 for no limit. The
	 * memory is taken when nodes are needed. The limit of a pool of type
	 * RTE_FIB_POOL_PCTRIE is at least RTE_FIB_PCTRIE_MIN_SIZE.
	 */
	size_t max_size;
};

/**
 * @warning
 * @b EXPERIMENTAL: this structure may change without prior notice.
 *
 * Statistics of a pool, in bytes.
 */
struct rte_fib_pool_stats {
	size_t used;		/**< Memory of the nodes in the FIBs. */
	size_t waiting;		/**< Memory of nodes removed, waiting for the readers. */
	/**
	 * Memory of the nodes the pool keeps for all the routes of its FIBs,
	 * written to their tables or not. The pool does not give it back.
	 */
	size_t reserved;
	size_t size;		/**< Memory taken from the system. */
	size_t max_size;	/**< Most memory the pool may take, 0 for no limit. */
};

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Create a pool that FIBs can share.
 *
 * @param name
 *   Name of the memory allocations of the pool.
 * @param socket_id
 *   NUMA socket of the pool memory, or SOCKET_ID_ANY.
 * @param conf
 *   Configuration.
 * @return
 *   Pool handle, or NULL with rte_errno set:
 *   - EINVAL: invalid parameter
 *   - ENOMEM: not enough memory
 */
__rte_experimental
struct rte_fib_pool *
rte_fib_pool_create(const char *name, int socket_id,
		    const struct rte_fib_pool_conf *conf);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Release a pool. Its memory is freed with the last FIB that uses it,
 * or at once if no FIB uses it.
 *
 * @param pool
 *   Pool handle, or NULL.
 */
__rte_experimental
void
rte_fib_pool_free(struct rte_fib_pool *pool);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Read the statistics of a pool.
 *
 * @param pool
 *   Pool handle.
 * @param stats
 *   Filled with the statistics.
 * @return
 *   0, or -EINVAL on invalid parameters.
 */
__rte_experimental
int
rte_fib_pool_get_stats(struct rte_fib_pool *pool,
		       struct rte_fib_pool_stats *stats);

#ifdef __cplusplus
}
#endif

#endif /* _RTE_FIB_POOL_H_ */
