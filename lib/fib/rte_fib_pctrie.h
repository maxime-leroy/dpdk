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
 * without one, a node removed by an update is free again at once.
 * An update may wait for the readers, whatever the RCU mode: the thread that
 * updates a FIB must not be an online reader of its RCU QSBR variable.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Smallest value of rte_fib_pctrie_conf::max_size. */
#define RTE_FIB_PCTRIE_MIN_SIZE (128 * 1024)

/**
 * @warning
 * @b EXPERIMENTAL: this structure may change without prior notice.
 *
 * Configuration of a FIB of type RTE_FIB_PCTRIE or RTE_FIB6_PCTRIE.
 */
struct rte_fib_pctrie_conf {
	/**
	 * Memory of the nodes of the FIB in bytes, taken when the FIB is
	 * created, at least RTE_FIB_PCTRIE_MIN_SIZE. The root array is not
	 * part of it.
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
};

#ifdef __cplusplus
}
#endif

#endif /* _RTE_FIB_PCTRIE_H_ */
