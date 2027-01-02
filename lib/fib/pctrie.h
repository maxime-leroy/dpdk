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

#include <rte_atomic.h>
#include <rte_bitops.h>
#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_compat.h>
#include <rte_ip6.h>
#include <rte_rcu_qsbr.h>
#include <rte_stdatomic.h>

#include "fib_chunks.h"

/*
 * Path-compressed trie: the longest prefix match table of the RTE_FIB_PCTRIE
 * and RTE_FIB6_PCTRIE types.
 *
 * A key is the address as bytes in network order, 4 or 16 of them. A root
 * array is indexed by the first root_bits of the key. Below it, each node
 * consumes whole key bytes:
 *
 *   group: 256 slots, one per value of the next key byte
 *   skip:  two key bytes or more that all the routes below have in common,
 *          and the leaf of a key that differs there; a wide skip, inside
 *          which routes end, holds that leaf for each of its bytes
 *
 * A slot holds a 64-bit entry: a leaf, or a pointer to a group or to a skip.
 * A leaf carries the next hop of the longest route covering the slot, so a
 * lookup goes down until it meets a leaf and never goes back up.
 *
 * An entry is 64 bits long:
 *
 *    63      56 55                                         2 1  0
 *   +----------+--------------------------------------------+----+
 *   | len + 1  |                  next hop                  | 00 |  leaf
 *   +----------+--------------------------------------------+----+
 *   |        address of a group or of a skip         | byte | tt |
 *   +------------------------------------------------+------+----+
 *                                                     5    2
 *
 * tt is 01 for a group, 10 for a skip and 11 for a wide skip; byte is the
 * index of the key byte after a skip (modulo 16), 0 for a group.
 *
 * The shape of a table only depends on the routes it holds, and on their next
 * hops for the routes it hides, never on the order in which they were added
 * or removed.
 *
 * Names used throughout: t is a table, p its pool, g a group, s a skip, e an
 * entry, depth the depth of a slot in bits (the key bits read before it),
 * byte_idx the index of a key byte, len the length of a route in bits. A
 * level is one key byte below the root: a group reads one, a skip several.
 */

/* Entry type, in the low 2 bits of an entry. */
#define PCTRIE_T_LEAF           0
#define PCTRIE_T_GROUP          1
#define PCTRIE_T_SKIP           2
#define PCTRIE_T_WIDE_SKIP      3
#define PCTRIE_TAG_MASK         UINT64_C(3)
#define PCTRIE_TAG(e)           ((e) & PCTRIE_TAG_MASK)
#define PCTRIE_IS_SKIP(e)       (((e) & PCTRIE_T_SKIP) != 0)

/* The index of the key byte after the skip of an entry, in bits 2 to 5 below its address. */
#define PCTRIE_BYTE_SHIFT       2
#define PCTRIE_BYTE_MASK        UINT64_C(0xf)
#define PCTRIE_BYTE(e)          ((unsigned int)(((e) >> PCTRIE_BYTE_SHIFT) & PCTRIE_BYTE_MASK))
#define PCTRIE_PTR_MASK         (~(PCTRIE_BYTE_MASK << PCTRIE_BYTE_SHIFT | PCTRIE_TAG_MASK))
#define PCTRIE_PTR(e)           ((void *)(uintptr_t)((e) & PCTRIE_PTR_MASK))

/*
 * The address of the group of an entry, equivalent to PCTRIE_PTR(e): the low
 * 6 bits of the entry of a group are its tag, PCTRIE_T_GROUP, and a key byte
 * index of 0, so taking the tag off clears them all.
 */
#define PCTRIE_GROUP_PTR(e)     ((void *)(uintptr_t)((e) - PCTRIE_T_GROUP))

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

#define PCTRIE_DEFAULT_ROOT_BITS        24

/*
 * Key bytes a skip covers at least. Fewer bytes that all the routes below
 * have in common are read by groups, each with one branch.
 */
#define PCTRIE_SKIP_MIN_BYTES   2

#define PCTRIE_GROUPS_PER_CHUNK         16
#define PCTRIE_SKIPS_PER_CHUNK          256
#define PCTRIE_WIDE_SKIPS_PER_CHUNK     16

typedef RTE_ATOMIC(uint64_t) pctrie_slot_t;

/*
 * Start of every kind of node, through which the writer reaches a node of
 * any kind. No lookup reads it: link is written while lookups may still go
 * through the node.
 */
struct pctrie_node {
	/* at the start of the node: its first bytes chain it in one list or the other */
	union {
		struct fib_chunk_obj free;              /* free: by the chunk allocator */
		struct rte_rcu_qsbr_list_node link;     /* removed: waiting for the lookups */
	};
	uint32_t chunk;                 /* index of its chunk in the pool */
	uint8_t kind;                   /* PCTRIE_K_GROUP, PCTRIE_K_SKIP or PCTRIE_K_WIDE_SKIP */
	uint8_t nb_bytes;               /* skip: number of skipped bytes */
	uint8_t start;                  /* skip: index of its first key byte */
};

struct pctrie_group {
	struct pctrie_node hdr;
	alignas(RTE_CACHE_LINE_MIN_SIZE) pctrie_slot_t slots[PCTRIE_GROUP_SLOTS];
};

struct __rte_cache_min_aligned pctrie_skip {
	struct pctrie_node hdr;
	/* skipped key bytes, at their place in the key */
	alignas(8) uint64_t pattern[PCTRIE_KEY_WORDS];
	/* UINT8_MAX at the place of each skipped byte */
	uint64_t mask[PCTRIE_KEY_WORDS];
	pctrie_slot_t next;     /* entry followed when the key matches */
	/*
	 * Leaf of a key that does not match: the longest route ending before
	 * the first byte that differs. A skip only has miss[0]; a wide skip has
	 * one per key byte, indexed by the index of that byte in the key.
	 */
	pctrie_slot_t miss[];
};

/* Bytes of a skip, and of a wide skip, rounded up to the alignment of the nodes. */
#define PCTRIE_SKIP_SIZE        (offsetof(struct pctrie_skip, miss) + sizeof(pctrie_slot_t))
#define PCTRIE_WIDE_SKIP_SIZE   RTE_ALIGN_CEIL(offsetof(struct pctrie_skip, miss) + \
					       PCTRIE_KEY_MAX * sizeof(pctrie_slot_t), \
					       RTE_CACHE_LINE_MIN_SIZE)

/* Kinds of node, the index of the per kind fields of a pool. */
enum {
	PCTRIE_K_GROUP,
	PCTRIE_K_SKIP,
	PCTRIE_K_WIDE_SKIP,
	PCTRIE_NB_KINDS
};

struct pctrie_node_counts {
	uint64_t nb_waiting;    /* removed, waiting for the lookups */
	uint64_t nb_all;        /* in the table of all its routes, wide skips as skips */
};

/* Nodes of one table, each kind cut from its own chunks. */
struct pctrie_pool {
	struct fib_chunks allocs[PCTRIE_NB_KINDS];
	size_t max_size;        /* most bytes of the chunks, 0: no limit */
	struct pctrie_node_counts counts[PCTRIE_NB_KINDS];
	/*
	 * routes that can end inside a skip: whole bytes long, below the root,
	 * with longer routes below them
	 */
	uint64_t nb_inner_ends;
	/* removed nodes, waiting for the lookups */
	struct rte_rcu_qsbr_list wait;
	struct rte_rcu_qsbr *v; /* the lookups to wait for, NULL: none */
	bool rcu_sync;          /* each update waits for the lookups */
};

struct pctrie_tbl {
	uint8_t root_bits;
	uint8_t root_shift;     /* PCTRIE_ROOT_WORD_BITS - root_bits */
	uint8_t root_bytes;     /* root_bits / PCTRIE_LEVEL_BITS */
	uint8_t key_len;        /* 4 or 16 */
	/* no route with the next hop of its covering route is written */
	bool hide;
	uint64_t def_nh;
	struct pctrie_pool pool;
	/* indexed by the first root_bits of the key */
	alignas(RTE_CACHE_LINE_SIZE) pctrie_slot_t root[];
};

/* Load the first 8 and the last 8 bytes of a key, as they are in memory. */
static inline void
pctrie_key_words(const uint8_t *key, uint64_t w[PCTRIE_KEY_WORDS])
{
	memcpy(w, key, PCTRIE_KEY_MAX);
}

/* Return the root index of a key. shift is the root_shift of the table. */
static inline uint32_t
pctrie_root_index(const uint8_t *key, uint8_t shift)
{
	uint32_t v;

	memcpy(&v, key, sizeof(v));
	return rte_be_to_cpu_32(v) >> shift;
}

/* Make a key of an IPv4 address in network byte order: its bytes, then zeroes. */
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
 * Read an entry: the writer publishes a node with a release store, and a
 * lookup only reads a node through the entry that points to it.
 */
static inline uint64_t
pctrie_load(const pctrie_slot_t *slot)
{
#ifdef RTE_ARCH_64
	uint64_t e = *(const uint64_t *)(uintptr_t)slot;

	/* the entry is read once: the compiler may not read the slot again */
	rte_compiler_barrier();
	return e;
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
 * Return the index of a key bit in the first byte where two keys differ. d
 * holds the bits that differ and is not 0.
 */
static inline unsigned int
pctrie_first_diff_bit(const uint64_t d[PCTRIE_KEY_WORDS])
{
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
	if (likely(d[0] != 0))
		return rte_ctz64(d[0]);

	return CHAR_BIT * sizeof(uint64_t) + rte_ctz64(d[1]);
#else
	if (likely(d[0] != 0))
		return rte_clz64(d[0]);

	return CHAR_BIT * sizeof(uint64_t) + rte_clz64(d[1]);
#endif
}

/*
 * Move a walk one node down: return the entry that the node of the entry e
 * holds for key, whose bytes before *byte_idx are already read, and move
 * *byte_idx past the bytes the node reads. A skip that does not match the key
 * returns the miss leaf of the first byte that differs.
 */
static inline uint64_t
pctrie_step(uint64_t e, const uint8_t *key, unsigned int *byte_idx)
{
	uint64_t w[PCTRIE_KEY_WORDS];
	uint64_t d[PCTRIE_KEY_WORDS];
	const struct pctrie_group *g;
	const struct pctrie_skip *s;
	const pctrie_slot_t *slot;
	unsigned int byte, wide;

	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		g = PCTRIE_GROUP_PTR(e);
		slot = &g->slots[key[*byte_idx]];
		(*byte_idx)++;
		return pctrie_load(slot);
	}

	s = PCTRIE_PTR(e);
	*byte_idx = PCTRIE_BYTE(e);
	pctrie_key_words(key, w);
	d[0] = (w[0] ^ s->pattern[0]) & s->mask[0];
	d[1] = (w[1] ^ s->pattern[1]) & s->mask[1];
	if ((d[0] | d[1]) != 0) {
		wide = e & (PCTRIE_T_WIDE_SKIP ^ PCTRIE_T_SKIP);      /* 1 or 0 */
		byte = pctrie_first_diff_bit(d) / PCTRIE_LEVEL_BITS;  /* index of the key byte */
		/* byte & -wide: wide ? byte : 0, without a branch */
		return pctrie_load(&s->miss[byte & -wide]);
	}

	return pctrie_load(&s->next);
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
 * Leaves and nodes, for the writer and the audit.
 */

/* A leaf: the next hop of the route of length len, or PCTRIE_NO_ROUTE. */
#define PCTRIE_LEAF(nh, len)    (((uint64_t)((len) + 1) << PCTRIE_LEN_SHIFT) | \
				 ((uint64_t)(nh) << PCTRIE_NH_SHIFT))
#define PCTRIE_LEAF_LEN(e)      ((int)((e) >> PCTRIE_LEN_SHIFT) - 1)

static inline unsigned int
pctrie_node_kind(const void *node)
{
	const struct pctrie_node *hdr = node;

	return hdr->kind;
}

/*
 * Return the slot of the miss leaf of the i-th byte of a skip. A skip has one
 * for all its bytes, a wide skip one per byte.
 */
static inline pctrie_slot_t *
pctrie_skip_miss_slot(const struct pctrie_skip *s, unsigned int i)
{
	struct pctrie_skip *writable = RTE_PTR_UNQUAL(s);

	return &writable->miss[pctrie_node_kind(s) == PCTRIE_K_WIDE_SKIP ? s->hdr.start + i : 0];
}

static inline uint64_t
pctrie_skip_miss(const struct pctrie_skip *s, unsigned int i)
{
	return pctrie_load(pctrie_skip_miss_slot(s, i));
}

/* Read nb miss leaves of the skip s, from its byte from on. */
static inline void
pctrie_skip_miss_read(const struct pctrie_skip *s, unsigned int from, unsigned int nb,
		      uint64_t *miss)
{
	unsigned int i;

	for (i = 0; i < nb; i++)
		miss[i] = pctrie_skip_miss(s, from + i);
}

/* Return the kind of a skip with these nb_bytes miss leaves: wide unless they are all the same. */
static inline unsigned int
pctrie_skip_kind(const uint64_t *miss, unsigned int nb_bytes)
{
	unsigned int i;

	for (i = 1; i < nb_bytes; i++)
		if (miss[i] != miss[0])
			return PCTRIE_K_WIDE_SKIP;

	return PCTRIE_K_SKIP;
}

/* Tell whether a longer route goes through a slot of a group at the given depth. */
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
pctrie_rcu_qsbr_add(struct pctrie_tbl *t, struct rte_rcu_qsbr *v, bool sync);

int
pctrie_pool_init(struct pctrie_pool *p, int socket_id, size_t max_size);

void
pctrie_pool_free(struct pctrie_pool *p);

void *
pctrie_pool_get(struct pctrie_pool *p, unsigned int kind);

void
pctrie_pool_retire(struct pctrie_pool *p, void *node);

uint64_t
pctrie_pool_min_node_count(const struct pctrie_pool *p, unsigned int kind);

int
pctrie_pool_reserve(struct pctrie_pool *p);

void
pctrie_pool_update_begin(struct pctrie_pool *p);

void
pctrie_pool_update_end(struct pctrie_pool *p);

int
pctrie_pool_rcu_qsbr_add(struct pctrie_pool *p, struct rte_rcu_qsbr *v, bool sync);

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
	uint64_t nb_groups;
	uint64_t nb_skips;              /* skips in the table, wide ones included */
	uint64_t nb_wide_skips;
	uint64_t nb_waiting;            /* removed nodes waiting for the lookups */
	uint64_t nb_free_groups;        /* groups that can be taken at once */
	uint64_t nb_free_skips;         /* skips that can be taken at once */
	uint64_t nb_free_wide_skips;    /* wide skips that can be taken at once */
	uint64_t nb_all_groups;         /* groups of the table of all the routes */
	uint64_t nb_all_skips;          /* skips of the table of all the routes */
	uint64_t nb_inner_ends;         /* routes that can end inside a skip */
	uint64_t digest;                /* of the nodes and leaves: equal for two equal tables */
};

/*
 * Walk the whole table and check that it has the shape its definition gives,
 * that each node is in use and reached from one entry, and that the counts of
 * the nodes of all the routes, nb_all and nb_inner_ends, recounted from the
 * RIB, are those of its pool.
 */
int
pctrie_table_audit(const struct pctrie_tbl *t, const int64_t nb_all[PCTRIE_NB_KINDS],
		   uint64_t nb_inner_ends, struct pctrie_audit *res);

/*
 * Walk the whole table of a FIB and check that it has the shape its definition
 * gives: no group that should be a skip, no skip that should be merged or
 * removed, leaves consistent with the depth of their slot, nodes in use and
 * reached from one entry each, node counts equal to the counters of the pool.
 * The next hops are not compared with the routes: the tests do it by lookups.
 * Returns 0, -ENOMEM, or -EINVAL after logging what is wrong.
 */
__rte_internal
int
rte_fib_pctrie_audit(struct rte_fib *fib, struct pctrie_audit *res);

__rte_internal
int
rte_fib6_pctrie_audit(struct rte_fib6 *fib, struct pctrie_audit *res);

#endif /* _PCTRIE_H_ */
