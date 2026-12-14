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
 * A next hop takes 54 bits: the creation of such a FIB with a larger default
 * next hop and the add of a route with a larger next hop fail with EINVAL.
 *
 * Lookups may run while such a FIB is updated only if an RCU QSBR variable
 * is attached to it with rte_fib_rcu_qsbr_add() or rte_fib6_rcu_qsbr_add():
 * without one, a node removed by an update is free again at once, and its
 * memory may be given back to the EAL heap, so that no lookup may run during
 * an update.
 * An update may wait for the readers, whatever the RCU mode: the thread that
 * updates a FIB must not be an online reader of its RCU QSBR variable.
 * The dq_size, reclaim_thd and reclaim_max fields of the RCU configuration
 * are not used.
 */

#include <stdint.h>

#include <rte_bitops.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Smallest limit of rte_fib_pctrie_conf::max_size, in kB. */
#define RTE_FIB_PCTRIE_MIN_SIZE 128

/**
 * Do not compress by next hop: write every route to the table, also a route
 * with the next hop of its covering route, which is not written by default.
 */
#define RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION RTE_BIT32(0)

/**
 * Configuration of a FIB of type RTE_FIB_PCTRIE or RTE_FIB6_PCTRIE: the
 * pctrie member of rte_fib_conf or rte_fib6_conf. A configuration of zeroes
 * gives the defaults: no limit of memory and the default root size.
 */
struct rte_fib_pctrie_conf {
	/**
	 * Limit, in kB, of the memory of the nodes of the FIB: at least
	 * RTE_FIB_PCTRIE_MIN_SIZE, or 0 for none. The memory is taken by
	 * chunks of nodes of one kind, when nodes are needed. The limit
	 * counts the chunks, full or not: an add can fail with -ENOSPC
	 * while the chunks of another kind have free nodes. The root
	 * array, the RIB and the metadata of the FIB are not part of it.
	 * Without a limit, the FIB takes what its routes need from the EAL
	 * heap. A limit keeps memory of that heap for its other users.
	 */
	uint32_t max_size;
	/** RTE_FIB_PCTRIE_F_* flags, or 0. */
	uint8_t flags;
	/**
	 * Number of address bits that index the root array: 8, 16 or 24, or 0
	 * for the default, 24. The root array takes 8 << root_bits bytes; a
	 * larger root saves node reads on lookup.
	 */
	uint8_t root_bits;
	/** Reserved for future fields: must be 0. */
	uint8_t reserved[2];
};

#ifdef __cplusplus
}
#endif

#endif /* _RTE_FIB_PCTRIE_H_ */
