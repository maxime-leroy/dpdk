/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef _PCTRIE_H_
#define _PCTRIE_H_

#include <limits.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <rte_bitops.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_compat.h>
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

/* Bytes of the longest key, and 64-bit words they take. */
#define PCTRIE_KEY_MAX          RTE_IPV6_ADDR_SIZE
#define PCTRIE_KEY_WORDS        (PCTRIE_KEY_MAX / sizeof(uint64_t))

/* The key bits of one level, and the slots of a group: one per value of them. */
#define PCTRIE_LEVEL_BITS       CHAR_BIT
#define PCTRIE_GROUP_SLOTS      (1 << PCTRIE_LEVEL_BITS)

/* rte_fib_pctrie_conf::max_size is in kB. */
#define PCTRIE_BYTES_PER_KB     1024

/* The root index is read from the first bits of the key, at most that many. */
#define PCTRIE_ROOT_WORD_BITS   32
#define PCTRIE_ROOT_BITS_MAX    24

/* Root bits of a table whose configuration gives none. */
#define PCTRIE_DEFAULT_ROOT_BITS        24

/* Nodes in a chunk of the pool. */
#define PCTRIE_GROUPS_PER_CHUNK         16

typedef RTE_ATOMIC(uint64_t) pctrie_slot_t;

/* Start of every kind of node, through which the writer reaches a node of any kind. */
struct pctrie_node {
	struct fib_chunk_obj free;      /* used by the chunk allocator */
	uint32_t chunk;                 /* index of its chunk in the pool */
	uint8_t kind;                   /* PCTRIE_K_GROUP */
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

/* Counts of the nodes of one kind. */
struct pctrie_node_counts {
	uint64_t nb_all;        /* in the table of all its routes */
};

/* Nodes of one table, each kind cut from its own chunks. */
struct pctrie_pool {
	struct fib_chunks allocs[PCTRIE_NB_KINDS];
	size_t max_size;        /* most bytes of the chunks, 0: no limit */
	struct pctrie_node_counts counts[PCTRIE_NB_KINDS];
};

struct pctrie_tbl {
	uint8_t root_bits;
	uint8_t root_shift;     /* PCTRIE_ROOT_WORD_BITS - root_bits */
	uint8_t root_bytes;     /* root_bits / PCTRIE_LEVEL_BITS */
	uint8_t key_len;        /* 4 or 16 */
	uint64_t def_nh;
	struct pctrie_pool pool;
	/* indexed by the first root_bits of the key */
	alignas(RTE_CACHE_LINE_SIZE) pctrie_slot_t root[];
};

/* The index of a key in the root of a table, shift being its root_shift. */
static inline uint32_t
pctrie_root_index(const uint8_t *key, uint8_t shift)
{
	uint32_t v;

	memcpy(&v, key, sizeof(v));
	return rte_be_to_cpu_32(v) >> shift;
}

/* An IPv4 address, in network byte order, as a key: its bytes, then zeroes. */
static inline void
pctrie_key_from_ip4(uint8_t key[PCTRIE_KEY_MAX], rte_be32_t ip)
{
	/* the address is the first 4 bytes of the first word, as they are in memory */
#if RTE_BYTE_ORDER == RTE_BIG_ENDIAN
	const unsigned int shift = CHAR_BIT * sizeof(ip);
#else
	const unsigned int shift = 0;
#endif
	const uint64_t w[PCTRIE_KEY_WORDS] = { (uint64_t)ip << shift };

	memcpy(key, w, PCTRIE_KEY_MAX);
}

/*
 * Read an entry with a plain load, as rte_lpm does: the writer publishes a
 * node with a release store, and a lookup only reads a node through the entry
 * that points to it. A relaxed atomic load gives the same order, but makes
 * GCC add an instruction to each step of the walk on aarch64. A 32-bit
 * target needs it, as its plain load is two loads.
 */
static inline uint64_t
pctrie_load(const pctrie_slot_t *slot)
{
#ifdef RTE_ARCH_64
	return *(const uint64_t *)(uintptr_t)slot;
#else
	return rte_atomic_load_explicit(slot, rte_memory_order_relaxed);
#endif
}

/*
 * Slot accessors of the writer. A node is filled with pctrie_slot_init() while
 * no lookup can reach it, then made reachable by one pctrie_slot_publish():
 * everything it points to must be complete before.
 */
static inline void
pctrie_slot_init(pctrie_slot_t *slot, uint64_t e)
{
	rte_atomic_store_explicit(slot, e, rte_memory_order_relaxed);
}

static inline void
pctrie_slot_publish(pctrie_slot_t *slot, uint64_t e)
{
	rte_atomic_store_explicit(slot, e, rte_memory_order_release);
}

/*
 * Move a walk one node down: return the entry that the group of the entry e
 * holds for key, whose bytes before *byte_idx are already read, and move
 * *byte_idx past the byte the group reads.
 */
static inline uint64_t
pctrie_step(uint64_t e, const uint8_t *key, unsigned int *byte_idx)
{
	const struct pctrie_group *g;
	const pctrie_slot_t *slot;

	g = PCTRIE_PTR(e);
	slot = &g->slots[key[*byte_idx]];
	(*byte_idx)++;
	return pctrie_load(slot);
}

/*
 * Follow the entry e of a root slot down to a leaf and return its next hop.
 * key points to PCTRIE_KEY_MAX bytes; an IPv4 key is padded with zeroes.
 */
static inline uint64_t
pctrie_walk(uint64_t e, const uint8_t *key, unsigned int byte_idx)
{
	while (PCTRIE_TAG(e) != PCTRIE_T_LEAF)
		e = pctrie_step(e, key, &byte_idx);

	return PCTRIE_NH(e);
}

/*
 * Leaves, for the writer and the audit.
 */

/* A leaf: the next hop of the route of length len, or PCTRIE_NO_ROUTE. */
#define PCTRIE_LEAF(nh, len)    (((uint64_t)((len) + 1) << PCTRIE_LEN_SHIFT) | \
				 ((uint64_t)(nh) << PCTRIE_NH_SHIFT))
#define PCTRIE_LEAF_LEN(e)      ((int)((e) >> PCTRIE_LEN_SHIFT) - 1)

/* A slot of a group at the given depth that a longer route goes through. */
static inline bool
pctrie_slot_is_branch(uint64_t e, unsigned int depth)
{
	return PCTRIE_TAG(e) != PCTRIE_T_LEAF || PCTRIE_LEAF_LEN(e) > (int)depth;
}

struct rte_fib_pctrie_conf;

struct pctrie_tbl *
pctrie_create(const char *name, int socket_id,
	      const struct rte_fib_pctrie_conf *conf, uint8_t key_len,
	      uint64_t def_nh);

void
pctrie_free(void *dp);

int
pctrie_pool_init(struct pctrie_pool *p, int socket_id, size_t max_size);

void
pctrie_pool_free(struct pctrie_pool *p);

void *
pctrie_pool_get(struct pctrie_pool *p, unsigned int kind);

void
pctrie_pool_retire(struct pctrie_pool *p, void *node);

int
pctrie_pool_reserve(struct pctrie_pool *p);

void
pctrie_add(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t nh);

void
pctrie_del(struct pctrie_tbl *t, const uint8_t *key, unsigned int len, uint64_t parent);

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n);

void
pctrie_lookup_bulk4_be(void *dp, const uint32_t *ips, uint64_t *next_hops,
		       const unsigned int n);

void
pctrie_lookup_bulk6(void *dp, const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n);

struct rte_fib;
struct rte_fib6;

int
pctrie4_modify(struct rte_fib *fib, uint32_t ip, uint8_t depth,
	       uint64_t next_hop, int op);

int
pctrie6_modify(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	       uint8_t depth, uint64_t next_hop, int op);

/* What the unit tests read from a table. */
struct pctrie_audit {
	uint64_t nb_groups;             /* groups in the table */
	uint64_t nb_free_groups;        /* groups that can be taken at once */
	uint64_t nb_all_groups;         /* groups of the table of all the routes */
	uint64_t digest;                /* of the nodes and leaves: equal for two equal tables */
};

/*
 * Walk the whole table and check that it has the shape its definition gives,
 * that each node is in use and reached from one entry, and that the counts of
 * the nodes of all the routes, nb_all, recounted from the RIB, are those of its
 * pool.
 */
int
pctrie_table_audit(const struct pctrie_tbl *t, const int64_t nb_all[PCTRIE_NB_KINDS],
		   struct pctrie_audit *res);

/*
 * Walk the whole table of a FIB and check that it has the shape its definition
 * gives: no group that should be a leaf, leaves consistent with the depth of
 * their slot, nodes in use and reached from one entry each, node counts equal
 * to the counters of the pool. The next hops are not compared with the routes:
 * the tests do it by lookups.
 * Returns 0, -ENOMEM, or -EINVAL after logging what is wrong.
 */
__rte_internal
int
rte_fib_pctrie_audit(struct rte_fib *fib, struct pctrie_audit *res);

/* The same for an IPv6 FIB. */
__rte_internal
int
rte_fib6_pctrie_audit(struct rte_fib6 *fib, struct pctrie_audit *res);

#endif /* _PCTRIE_H_ */
