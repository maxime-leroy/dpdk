/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef _PCTRIE_H_
#define _PCTRIE_H_

#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/queue.h>

#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_compat.h>
#include <rte_ip6.h>
#include <rte_rcu_qsbr.h>
#include <rte_stdatomic.h>

#include <rte_fib_pool.h>

/*
 * Path-compressed trie: the longest prefix match table of the RTE_FIB_PCTRIE
 * and RTE_FIB6_PCTRIE types.
 *
 * A key is the address as bytes in network order, 4 or 16 of them. A root
 * array is indexed by the first root_bits of the key. Below it, each node
 * consumes whole key bytes:
 *
 *   group: 256 slots, one per value of the next key byte
 *   skip:  the key bytes that all the routes below have in common
 *
 * A slot holds a 64-bit entry: a leaf, or a pointer to a group or to a skip.
 * A leaf carries the next hop of the longest route covering the slot, so a
 * lookup goes down until it meets a leaf and never goes back up.
 *
 * The shape of a table only depends on the routes it holds, never on the
 * order in which they were added or removed, nor on their next hops.
 */

/* Entry type, in the low 2 bits of an entry. */
#define PCTRIE_T_LEAF	0
#define PCTRIE_T_GROUP	1
#define PCTRIE_T_SKIP	2
#define PCTRIE_TAG(e)	((e) & UINT64_C(3))
#define PCTRIE_PTR(e)	((void *)(uintptr_t)((e) & ~UINT64_C(3)))

/*
 * A leaf holds the next hop in bits 2 to 55, and in bits 56 to 63 the length
 * of the route it belongs to plus one (0: no route, the default next hop).
 */
#define PCTRIE_NH_SHIFT	2
#define PCTRIE_NH_MASK	UINT64_C(0x00fffffffffffffc)
#define PCTRIE_MAX_NH	(PCTRIE_NH_MASK >> PCTRIE_NH_SHIFT)
#define PCTRIE_NH(e)	(((e) & PCTRIE_NH_MASK) >> PCTRIE_NH_SHIFT)

#define PCTRIE_KEY_MAX	16

/* Root bits of a table whose configuration gives none. */
#define PCTRIE_DEFAULT_ROOT_BITS	24

typedef RTE_ATOMIC(uint64_t) pctrie_slot_t;

union pctrie_link {
	void *free_next;			/* free: next free node */
	struct rte_rcu_qsbr_list_node wait;	/* removed: waiting for the lookups */
};

/*
 * Start of both kinds of node, through which the writer reaches a node of
 * any kind. Only the writer uses it: a lookup never reads it, so it can be
 * written while lookups are still going through the node.
 */
struct pctrie_node {
	union pctrie_link link;
	uint32_t chunk;		/* index of its chunk in the pool */
};

struct pctrie_group {
	union pctrie_link link;	/* struct pctrie_node */
	uint32_t chunk;
	/* shifts consecutive groups by one cache line */
	uint8_t pad[RTE_CACHE_LINE_MIN_SIZE - sizeof(union pctrie_link) -
		sizeof(uint32_t)];
	pctrie_slot_t e[256];
};

struct pctrie_skip {
	union pctrie_link link;	/* struct pctrie_node */
	uint32_t chunk;
	uint8_t len;		/* number of skipped bytes */
	uint8_t pad[3];
	uint64_t pat[2];	/* skipped key bytes, at their place in the key */
	uint64_t mask[2];	/* 0xff at the place of each skipped byte */
	pctrie_slot_t next;	/* entry followed when the key matches */
	pctrie_slot_t miss;	/* leaf returned when it does not */
};

/* Kinds of node, the index of the per kind fields of a pool. */
enum {
	PCTRIE_K_GROUP,
	PCTRIE_K_SKIP,
	PCTRIE_KINDS
};

/* Nodes of one kind. */
struct pctrie_nodes {
	uint32_t first_free;	/* lowest chunk with free nodes, UINT32_MAX: none */
	uint32_t n_empty;	/* chunks whose nodes are all free */
	uint32_t n_free;
	uint64_t used;		/* in the tables */
	uint64_t waiting;	/* removed, waiting for the lookups */
	uint64_t total;		/* cut from the chunks so far */
	uint64_t all;		/* in the tables of all their routes */
};

/* Memory taken from the system at once, and cut into nodes of one kind. */
#define PCTRIE_CHUNK_SIZE	(64 * 1024)

struct pctrie_chunk {
	uint8_t *mem;		/* NULL: given back to the system */
	void *free;		/* free nodes, chained through their link */
	uint32_t n_free;
	uint8_t kind;
};

struct pctrie_tbl;

/*
 * Pool of type RTE_FIB_POOL_PCTRIE: nodes of the tables of one or more FIBs,
 * cut in chunks taken when nodes are needed. The caller serializes the updates
 * of all these tables.
 */
struct rte_fib_pool {
	enum rte_fib_pool_type type;
	uint32_t refcnt;	/* the creator, and one per table */
	TAILQ_HEAD(, pctrie_tbl) tables;
	struct rte_rcu_qsbr *v;		/* RCU QSBR variable of its tables */
	/* removed nodes of its tables, waiting for the lookups */
	struct rte_rcu_qsbr_list wait;
	int socket_id;
	size_t max_size;	/* most memory of the chunks, 0: no limit */
	struct pctrie_chunk *chunks;
	uint32_t nb_chunks;	/* entries of chunks in use, given back or not */
	uint32_t chunks_cap;	/* entries of chunks */
	uint32_t live_chunks;	/* chunks not given back */
	struct pctrie_nodes kind[PCTRIE_KINDS];
};

struct pctrie_tbl {
	uint8_t root_bits;
	uint8_t root_shift;	/* 32 - root_bits */
	uint8_t root_bytes;	/* root_bits / 8 */
	uint8_t key_len;	/* 4 or 16 */
	/* no route with the next hop of its covering route is written */
	bool hide;
	bool rcu_sync;
	struct rte_rcu_qsbr *v;
	uint64_t def_nh;
	/* nodes of each kind of the table that would hold all the routes */
	uint64_t all[PCTRIE_KINDS];
	struct rte_fib_pool *pool;
	TAILQ_ENTRY(pctrie_tbl) next;	/* in the tables of the pool */
	/* indexed by the first root_bits of the key */
	alignas(RTE_CACHE_LINE_SIZE) pctrie_slot_t root[];
};

static inline uint8_t
pctrie_root_bits(const void *dp)
{
	const struct pctrie_tbl *t = dp;

	return t->root_bits;
}

/* The first 8 and last 8 bytes of a key, as they are in memory. */
static inline void
pctrie_key_words(const uint8_t *key, uint64_t w[2])
{
	memcpy(w, key, PCTRIE_KEY_MAX);
}

static inline uint32_t
pctrie_root_index(const struct pctrie_tbl *t, const uint8_t *key)
{
	uint32_t v;

	memcpy(&v, key, sizeof(v));
	return rte_be_to_cpu_32(v) >> t->root_shift;
}

/*
 * The writer publishes a node with a release store. A lookup reads a node
 * through the entry that points to it: this dependency orders the two reads,
 * so an acquire load is not required.
 */
static inline uint64_t
pctrie_load(const pctrie_slot_t *slot)
{
	return rte_atomic_load_explicit(slot, rte_memory_order_relaxed);
}

/*
 * Move a walk one node down: return the entry that the node of the entry e
 * holds for key, whose bytes before *b are already read, and move *b past
 * the bytes the node reads. A skip that does not match the key returns its
 * miss leaf.
 */
static inline uint64_t
pctrie_step(uint64_t e, const uint8_t *key, unsigned int *b)
{
	const struct pctrie_group *g;
	const struct pctrie_skip *s;
	uint64_t w[2];

	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		g = PCTRIE_PTR(e);
		return pctrie_load(&g->e[key[(*b)++]]);
	}
	s = PCTRIE_PTR(e);
	pctrie_key_words(key, w);
	if ((((w[0] ^ s->pat[0]) & s->mask[0]) |
			((w[1] ^ s->pat[1]) & s->mask[1])) != 0)
		return pctrie_load(&s->miss);
	*b += s->len;
	return pctrie_load(&s->next);
}

/*
 * Follow the entry e of a root slot down to a leaf and return its next hop.
 * key points to PCTRIE_KEY_MAX bytes; an IPv4 key is padded with zeroes.
 */
static inline uint64_t
pctrie_walk(const struct pctrie_tbl *t, uint64_t e, const uint8_t *key)
{
	unsigned int b = t->root_bytes;

	while (PCTRIE_TAG(e) != PCTRIE_T_LEAF)
		e = pctrie_step(e, key, &b);
	return PCTRIE_NH(e);
}

struct rte_fib_pool *
pctrie_pool_create(const char *name, int socket_id, size_t max_size);

void
pctrie_pool_release(struct rte_fib_pool *p);

void
pctrie_pool_get_stats(struct rte_fib_pool *p, struct rte_fib_pool_stats *stats);

struct rte_fib_pctrie_conf;

struct pctrie_tbl *
pctrie_create(const char *name, int socket_id,
	      const struct rte_fib_pctrie_conf *conf, uint8_t key_len,
	      uint64_t def_nh);

void
pctrie_free(void *dp);

int
pctrie_rcu_qsbr_add(struct pctrie_tbl *t, struct rte_rcu_qsbr *v, bool sync);

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n);

void
pctrie_lookup_bulk4_be(void *dp, const uint32_t *ips, uint64_t *next_hops,
		       const unsigned int n);

void
pctrie_lookup_bulk6(void *dp, const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n);

/*
 * Lookups across tables of the same root size: the address i is looked up in
 * the table dps[i].
 */
typedef void (*pctrie_group_lookup4_t)(void * const *dps, const uint32_t *ips,
				       uint64_t *next_hops,
				       const unsigned int n);

typedef void (*pctrie_group_lookup6_t)(void * const *dps,
				       const struct rte_ipv6_addr *ips,
				       uint64_t *next_hops,
				       const unsigned int n);

/* The lookup across tables of root_bits root bits, NULL when there is none. */
pctrie_group_lookup4_t
pctrie_group_lookup4(uint8_t root_bits, bool be);

pctrie_group_lookup6_t
pctrie_group_lookup6(uint8_t root_bits);

struct rte_fib;
struct rte_fib6;

int
pctrie4_modify(struct rte_fib *fib, uint32_t ip, uint8_t depth,
	       uint64_t next_hop, int op);

int
pctrie6_modify(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	       uint8_t depth, uint64_t next_hop, int op);

/* What the unit tests read from a table. */
struct pctrie_check {
	uint64_t groups;	/* groups in the table */
	uint64_t skips;		/* skips in the table */
	uint64_t waiting;	/* removed from the tables, waiting for the lookups */
	uint64_t free_groups;	/* groups of the pool that can be taken at once */
	uint64_t free_skips;	/* skips of the pool that can be taken at once */
	uint64_t all_groups;	/* groups of the table of all the routes */
	uint64_t all_skips;	/* skips of the table of all the routes */
	uint64_t digest;	/* equal for two tables of the same shape */
};

/*
 * Walk the tables of a pool and check that each has the shape its definition
 * gives: no group that should be a skip, no skip that should be merged or
 * removed, leaves consistent with the depth of their slot. Check that the
 * nodes found and waiting are those counted by the pool, and that no node is
 * lost. Returns 0, or -EINVAL after logging what is wrong.
 */
__rte_internal
int
rte_fib_pctrie_check(void *dp, struct pctrie_check *res);

/*
 * From now on, write every route of the FIB to its table, also the routes
 * with the next hop of their covering route. The unit tests compare a FIB
 * with such a table. To be called before the first route is added.
 */
__rte_internal
void
rte_fib_pctrie_write_all(void *dp);

#endif /* _PCTRIE_H_ */
