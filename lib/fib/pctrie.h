/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef _PCTRIE_H_
#define _PCTRIE_H_

#include <limits.h>
#include <stdalign.h>
#include <stdint.h>

#include <rte_bitops.h>
#include <rte_common.h>
#include <rte_ip6.h>
#include <rte_stdatomic.h>

#include "fib_chunks.h"

/*
 * Path-compressed trie: the longest prefix match table of the RTE_FIB_PCTRIE
 * and RTE_FIB6_PCTRIE types.
 *
 * A key is the address as bytes in network order, 4 or 16 of them. A root
 * array is indexed by the first root_bits of the key. Below it, each node
 * consumes one key byte:
 *
 *   group: 256 slots, one per value of the next key byte
 *
 * A slot holds a 64-bit entry: a leaf, or a pointer to a group. A leaf
 * carries the next hop of the longest route covering the slot, so a lookup
 * goes down until it meets a leaf and never goes back up.
 *
 * An entry is 64 bits long:
 *
 *    63      56 55                                         2 1  0
 *   +----------+--------------------------------------------+----+
 *   | len + 1  |                  next hop                  | 00 |  leaf
 *   +----------+--------------------------------------------+----+
 *   |                  address of a group                   | 01 |  group
 *   +-------------------------------------------------------+----+
 *
 * The shape of a table only depends on the routes it holds, never on the
 * order in which they were added or removed.
 *
 * Names used throughout: t is a table, p its pool, g a group, e an entry,
 * depth the depth of a slot in bits (the key bits read before it), byte_idx
 * the index of a key byte, len the length of a route in bits. A level is one
 * key byte below the root: a group reads one.
 */

/* Entry type, in the low 2 bits of an entry. */
#define PCTRIE_T_LEAF           0
#define PCTRIE_T_GROUP          1
#define PCTRIE_TAG_MASK         UINT64_C(3)
#define PCTRIE_TAG(e)           ((e) & PCTRIE_TAG_MASK)

/* The address of the node of an entry. */
#define PCTRIE_PTR_MASK         (~PCTRIE_TAG_MASK)
#define PCTRIE_PTR(e)           ((void *)(uintptr_t)((e) & PCTRIE_PTR_MASK))

/*
 * A leaf holds the next hop in bits 2 to 55, and in bits 56 to 63 the length
 * of the route it belongs to plus one (0: no route, the default next hop).
 */
#define PCTRIE_NH_SHIFT         2
#define PCTRIE_LEN_SHIFT        56
#define PCTRIE_NH_MASK          RTE_GENMASK64(PCTRIE_LEN_SHIFT - 1, PCTRIE_NH_SHIFT)
#define PCTRIE_MAX_NH           (PCTRIE_NH_MASK >> PCTRIE_NH_SHIFT)
#define PCTRIE_NH(e)            (((e) & PCTRIE_NH_MASK) >> PCTRIE_NH_SHIFT)

/* The length in a leaf that belongs to no route. */
#define PCTRIE_NO_ROUTE (-1)

/* The key bits of one level, and the slots of a group: one per value of them. */
#define PCTRIE_LEVEL_BITS       CHAR_BIT
#define PCTRIE_GROUP_SLOTS      (1 << PCTRIE_LEVEL_BITS)

/* rte_fib_pctrie_conf::max_size is in kB. */
#define PCTRIE_BYTES_PER_KB     1024

/* Most bits of the root index. */
#define PCTRIE_ROOT_BITS_MAX    24

/* Root bits of a table whose configuration gives none. */
#define PCTRIE_DEFAULT_ROOT_BITS        24

/* Nodes in a chunk of the pool. */
#define PCTRIE_GROUPS_PER_CHUNK         16

typedef RTE_ATOMIC(uint64_t) pctrie_slot_t;

/* Start of every kind of node. */
struct pctrie_node {
	struct fib_chunk_obj free;      /* used by the chunk allocator */
};

struct pctrie_group {
	struct pctrie_node hdr;
	pctrie_slot_t slots[PCTRIE_GROUP_SLOTS];
};

/* Kinds of node, the index of the per kind fields of a pool. */
enum {
	PCTRIE_K_GROUP,
	PCTRIE_NB_KINDS
};

/* Nodes of one table, each kind cut from its own chunks. */
struct pctrie_pool {
	struct fib_chunks allocs[PCTRIE_NB_KINDS];
};

struct pctrie_tbl {
	uint8_t root_bits;
	struct pctrie_pool pool;
	/* indexed by the first root_bits of the key */
	alignas(RTE_CACHE_LINE_SIZE) pctrie_slot_t root[];
};

/* Write a slot that no lookup can reach yet. */
static inline void
pctrie_slot_init(pctrie_slot_t *slot, uint64_t e)
{
	rte_atomic_store_explicit(slot, e, rte_memory_order_relaxed);
}

/*
 * Leaves, for the writer.
 */

/* A leaf: the next hop of the route of length len, or PCTRIE_NO_ROUTE. */
#define PCTRIE_LEAF(nh, len)    (((uint64_t)((len) + 1) << PCTRIE_LEN_SHIFT) | \
				 ((uint64_t)(nh) << PCTRIE_NH_SHIFT))

struct rte_fib_pctrie_conf;

struct pctrie_tbl *
pctrie_create(const char *name, int socket_id,
	      const struct rte_fib_pctrie_conf *conf, uint64_t def_nh);

void
pctrie_free(void *dp);

int
pctrie_pool_init(struct pctrie_pool *p, int socket_id);

void
pctrie_pool_free(struct pctrie_pool *p);

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n);

void
pctrie_lookup_bulk6(void *dp, const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n);

#endif /* _PCTRIE_H_ */
