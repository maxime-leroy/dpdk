/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <eal_export.h>
#include <rte_common.h>
#include <rte_debug.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_prefetch.h>

#include <rte_rib.h>
#include <rte_rib6.h>
#include <rte_fib.h>
#include <rte_fib6.h>
#include <rte_fib_pctrie.h>
#include <rib_internal.h>
#include <rib6_internal.h>

#include "fib_log.h"
#include "pctrie.h"

static const uint32_t node_size[PCTRIE_KINDS] = {
	[PCTRIE_K_GROUP] = sizeof(struct pctrie_group),
	[PCTRIE_K_SKIP] = sizeof(struct pctrie_skip),
};

/* The most nodes one add takes, and the most skips one delete takes. */
#define ADD_GROUPS	2
#define ADD_SKIPS	3
#define DEL_SKIPS	2

/* A leaf: the next hop of the route of length len (-1: no route). */
#define LEAF(nh, len)	(((uint64_t)((len) + 1) << 56) | ((uint64_t)(nh) << PCTRIE_NH_SHIFT))
#define LEAF_LEN(e)	((int)((e) >> 56) - 1)
#define GROUP_ENTRY(g)	((uint64_t)(uintptr_t)(g) | PCTRIE_T_GROUP)
#define SKIP_ENTRY(s)	((uint64_t)(uintptr_t)(s) | PCTRIE_T_SKIP)

/*
 * Slot accessors of the writer. A node is filled with init() while no lookup
 * can reach it, then made reachable by one publish(): everything it points
 * to must be complete before.
 */
static inline uint64_t
ld(const pctrie_slot_t *slot)
{
	return rte_atomic_load_explicit(slot, rte_memory_order_relaxed);
}

static inline void
init(pctrie_slot_t *slot, uint64_t e)
{
	rte_atomic_store_explicit(slot, e, rte_memory_order_relaxed);
}

static inline void
publish(pctrie_slot_t *slot, uint64_t e)
{
	rte_atomic_store_explicit(slot, e, rte_memory_order_release);
}

/* The key bytes skipped by a skip that starts at byte b of the key. */
static inline const uint8_t *
skip_bytes(const struct pctrie_skip *s, unsigned int b)
{
	return (const uint8_t *)s->pat + b;
}

/*
 * Node pool.
 *
 * Each chunk keeps its own free nodes. Nodes are taken from the lowest chunk
 * that has free ones, so that the highest chunks empty first and can be given
 * back.
 */

/* The chunk of a node of any kind. */
static inline struct pctrie_chunk *
chunk_of(const struct rte_fib_pool *p, const void *node)
{
	const struct pctrie_node *n = node;

	return &p->chunks[n->chunk];
}

/* Nodes of kind k in a chunk. */
static inline uint32_t
per_chunk(unsigned int k)
{
	return PCTRIE_CHUNK_SIZE / node_size[k];
}

/* The lowest chunk with free nodes of kind k from index i on. */
static uint32_t
pool_next_free(const struct rte_fib_pool *p, unsigned int k, uint32_t i)
{
	for (; i < p->nb_chunks; i++) {
		const struct pctrie_chunk *c = &p->chunks[i];

		if (c->mem != NULL && c->kind == k && c->n_free != 0)
			return i;
	}
	return UINT32_MAX;
}

/* A node is free: give it back to its chunk. */
static void
pool_put(struct rte_fib_pool *p, void *node)
{
	struct pctrie_chunk *c = chunk_of(p, node);
	struct pctrie_nodes *n = &p->kind[c->kind];
	uint32_t i = c - p->chunks;
	union pctrie_link *l = node;

	l->free_next = c->free;
	c->free = node;
	if (++c->n_free == per_chunk(c->kind))
		n->n_empty++;
	if (i < n->first_free)
		n->first_free = i;
	n->n_free++;
}

/* Take a free node of kind k, which the caller knows exists. */
static void *
pool_take(struct rte_fib_pool *p, unsigned int k)
{
	struct pctrie_nodes *n = &p->kind[k];
	struct pctrie_chunk *c;
	union pctrie_link *l;

	RTE_VERIFY(n->n_free != 0);
	c = &p->chunks[n->first_free];
	if (c->n_free == per_chunk(k))
		n->n_empty--;
	l = c->free;
	c->free = l->free_next;
	if (--c->n_free == 0)
		n->first_free = pool_next_free(p, k, n->first_free + 1);
	n->n_free--;
	n->used++;
	return l;
}

/*
 * Take a chunk from the system and cut it into free nodes of kind k.
 * Returns -ENOSPC at the limit of the pool, -ENOMEM without memory.
 */
static int
pool_carve(struct rte_fib_pool *p, unsigned int k)
{
	uint8_t *mem;
	uint32_t i, x;

	if (p->max_size != 0 &&
			(size_t)(p->live_chunks + 1) * PCTRIE_CHUNK_SIZE > p->max_size)
		return -ENOSPC;
	/* the entry of a chunk given back, when there is one, or a new one */
	i = p->nb_chunks;
	if (p->live_chunks < p->nb_chunks) {
		for (i = 0; i < p->nb_chunks; i++)
			if (p->chunks[i].mem == NULL)
				break;
	}
	if (i == p->chunks_cap) {
		uint32_t cap = RTE_MAX(16u, 2 * p->chunks_cap);
		struct pctrie_chunk *chunks = rte_realloc_socket(p->chunks,
			cap * sizeof(*chunks), 0, p->socket_id);

		if (chunks == NULL)
			return -ENOMEM;
		p->chunks = chunks;
		p->chunks_cap = cap;
	}
	mem = rte_malloc_socket(NULL, PCTRIE_CHUNK_SIZE, RTE_CACHE_LINE_SIZE,
				p->socket_id);
	if (mem == NULL)
		return -ENOMEM;
	if (i == p->nb_chunks)
		p->nb_chunks++;
	p->live_chunks++;
	p->chunks[i] = (struct pctrie_chunk){ .mem = mem, .kind = k };
	for (x = 0; x < per_chunk(k); x++) {
		struct pctrie_node *n = (struct pctrie_node *)(mem + x * node_size[k]);

		n->chunk = i;
		pool_put(p, n);
	}
	p->kind[k].total += per_chunk(k);
	return 0;
}

/* Give a chunk whose nodes are all free back to the system. */
static void
pool_give_back(struct rte_fib_pool *p, uint32_t i)
{
	struct pctrie_chunk *c = &p->chunks[i];
	unsigned int k = c->kind;
	struct pctrie_nodes *n = &p->kind[k];

	n->n_free -= c->n_free;
	n->total -= per_chunk(k);
	n->n_empty--;
	p->live_chunks--;
	rte_free(c->mem);
	*c = (struct pctrie_chunk){ .mem = NULL };
	if (n->first_free == i)
		n->first_free = pool_next_free(p, k, i + 1);
	while (p->nb_chunks > 0 && p->chunks[p->nb_chunks - 1].mem == NULL)
		p->nb_chunks--;
}

/* A node removed from a table has waited long enough: it is free again. */
static void
wait_done(void *arg, struct rte_rcu_qsbr_list_node *wait)
{
	union pctrie_link *l = container_of(wait, union pctrie_link, wait);
	struct rte_fib_pool *p = arg;

	p->kind[chunk_of(p, l)->kind].waiting--;
	pool_put(p, l);
}

/*
 * Give a node back once it is out of the table: lookups may still be going
 * through it, so it only becomes free after they are done.
 */
static void
retire(struct pctrie_tbl *t, void *node)
{
	struct pctrie_nodes *n = &t->pool->kind[chunk_of(t->pool, node)->kind];
	union pctrie_link *l = node;

	n->used--;
	n->waiting++;
	rte_rcu_qsbr_list_add(&t->pool->wait, &l->wait);
}

/*
 * The nodes of kind k the pool owns, free, in a table or waiting for the
 * lookups, so that no delete and no next hop change ever lacks one.
 *
 * A table only holds its visible routes, a subset of all its routes, and
 * whatever the updates, it holds a subset. The table of a subset of routes
 * never has more groups than the table of all of them, nor more skips than
 * its groups and skips together. The pool owns that much for all the routes
 * of its tables, plus what one add takes before the nodes it replaces are
 * removed.
 */
static uint64_t
kept(const struct rte_fib_pool *p, unsigned int k)
{
	uint64_t groups = p->kind[PCTRIE_K_GROUP].all;

	if (k == PCTRIE_K_GROUP)
		return groups + ADD_GROUPS;
	return groups + p->kind[PCTRIE_K_SKIP].all + ADD_SKIPS;
}

/*
 * The first kind of node the pool lacks to give need[k] nodes of each kind k
 * at once and to own its due, or PCTRIE_KINDS if it lacks none.
 */
static unsigned int
pool_short(const struct rte_fib_pool *p, const uint32_t need[PCTRIE_KINDS])
{
	unsigned int k;

	for (k = 0; k < PCTRIE_KINDS; k++)
		if (p->kind[k].n_free < need[k] || p->kind[k].total < kept(p, k))
			return k;
	return PCTRIE_KINDS;
}

/*
 * Make sure that need[k] nodes of each kind k can be taken at once, and that
 * the pool owns its due. The nodes removed from any table of the pool count.
 * Returns -ENOSPC when the pool is at its limit, -ENOMEM without memory.
 */
static int
pool_reserve(struct pctrie_tbl *t, const uint32_t need[PCTRIE_KINDS])
{
	struct rte_fib_pool *p = t->pool;
	unsigned int k;
	int ret = 0;

	if (pool_short(p, need) == PCTRIE_KINDS)
		return 0;
	rte_rcu_qsbr_list_reclaim(&p->wait);
	while ((k = pool_short(p, need)) != PCTRIE_KINDS) {
		ret = pool_carve(p, k);
		if (ret != 0)
			break;
	}
	if (k == PCTRIE_KINDS)
		return 0;
	/* Last resort: wait for the lookups that hold the removed nodes. */
	if (rte_rcu_qsbr_list_count(&p->wait) == 0)
		return ret;
	rte_rcu_qsbr_list_flush(&p->wait);
	return pool_short(p, need) == PCTRIE_KINDS ? 0 : ret;
}

/*
 * Secure the nodes of an add before the table changes, so that a refused add
 * leaves it untouched.
 */
static bool
add_reserve(struct pctrie_tbl *t)
{
	static const uint32_t need[PCTRIE_KINDS] = {
		[PCTRIE_K_GROUP] = ADD_GROUPS,
		[PCTRIE_K_SKIP] = ADD_SKIPS,
	};

	return pool_reserve(t, need) == 0;
}

/* The pool owns the skips of every possible delete. */
static bool
del_reserve(struct pctrie_tbl *t)
{
	static const uint32_t need[PCTRIE_KINDS] = {
		[PCTRIE_K_SKIP] = DEL_SKIPS,
	};

	return pool_reserve(t, need) == 0;
}

/*
 * An empty chunk of nodes of kind k can be given back: another one stays for
 * the next updates, and the pool owns its due without it.
 */
static bool
pool_can_give(const struct rte_fib_pool *p, unsigned int k)
{
	return p->kind[k].n_empty > 1 &&
		p->kind[k].total >= per_chunk(k) + kept(p, k);
}

/*
 * Give back the chunks whose nodes are all free, but one of each kind for the
 * next updates, and the nodes the pool must own.
 */
static void
pool_shrink(struct rte_fib_pool *p)
{
	uint32_t i = p->nb_chunks;

	/* the chunks are only walked when one of them can be given back */
	while (i-- > 0 && (pool_can_give(p, PCTRIE_K_GROUP) ||
			pool_can_give(p, PCTRIE_K_SKIP))) {
		const struct pctrie_chunk *c = &p->chunks[i];

		if (c->mem != NULL && c->n_free == per_chunk(c->kind) &&
				pool_can_give(p, c->kind))
			pool_give_back(p, i);
	}
}

/* A group whose 256 slots hold the entry fill. */
static struct pctrie_group *
group_new(struct rte_fib_pool *p, uint64_t fill)
{
	struct pctrie_group *g = pool_take(p, PCTRIE_K_GROUP);
	unsigned int x;

	for (x = 0; x < RTE_DIM(g->e); x++)
		init(&g->e[x], fill);
	return g;
}

/*
 * The entry of a skip over the n key bytes found at bytes, which sit at byte
 * b of the key: miss when the key differs, next when it matches.
 */
static uint64_t
skip_new(struct rte_fib_pool *p, const uint8_t *bytes, unsigned int b,
	 unsigned int n, uint64_t miss, uint64_t next)
{
	uint8_t pat[PCTRIE_KEY_MAX] = {0};
	uint8_t mask[PCTRIE_KEY_MAX] = {0};
	struct pctrie_skip *s;

	RTE_VERIFY(n >= 1 && b + n <= PCTRIE_KEY_MAX);
	memcpy(pat + b, bytes, n);
	memset(mask + b, 0xff, n);
	s = pool_take(p, PCTRIE_K_SKIP);
	memcpy(s->pat, pat, sizeof(s->pat));
	memcpy(s->mask, mask, sizeof(s->mask));
	s->len = n;
	init(&s->miss, miss);
	init(&s->next, next);
	return SKIP_ENTRY(s);
}

/* Give back at once the nodes below an entry that no lookup can reach. */
static void
free_below(struct rte_fib_pool *p, uint64_t e)
{
	unsigned int x;

	if (PCTRIE_TAG(e) == PCTRIE_T_LEAF)
		return;
	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		const struct pctrie_group *g = PCTRIE_PTR(e);

		for (x = 0; x < RTE_DIM(g->e); x++)
			free_below(p, ld(&g->e[x]));
	} else {
		const struct pctrie_skip *s = PCTRIE_PTR(e);

		free_below(p, ld(&s->next));
	}
	p->kind[chunk_of(p, PCTRIE_PTR(e))->kind].used--;
	pool_put(p, PCTRIE_PTR(e));
}

/*
 * Writing a route in the slots it covers.
 */

/*
 * Rewrite with leaf the leaves, and the miss leaf of the skips, found in the
 * slots first to end - 1 of an array of slots of depth d, and below them,
 * that belong to a route of length len exactly, or of length len and shorter.
 * The array has 1 << bits slots, indexed by the last bits of the key before
 * depth d. Nothing is allocated and each slot is written on its own: a lookup
 * sees the old or the new leaf.
 *
 * The leaf of a slot, or the miss leaf of a skip, belongs to the longest
 * route that covers the whole slot. When that route is longer than len, it
 * covers the block of the slots of its prefix, and nothing in or below them
 * belongs to the route of length len: the block is skipped at once.
 */
static void
paint_slots(pctrie_slot_t *slots, uint32_t first, uint32_t end, unsigned int d,
	    unsigned int bits, int len, bool exact, uint64_t leaf)
{
	uint32_t i = first;

	while (i < end) {
		pctrie_slot_t *owned = &slots[i];
		uint64_t e = ld(owned);
		struct pctrie_skip *s = NULL;
		int owner;

		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			paint_slots(g->e, 0, RTE_DIM(g->e), d + 8, 8, len, exact,
				    leaf);
			i++;
			continue;
		}
		if (PCTRIE_TAG(e) == PCTRIE_T_SKIP) {
			s = PCTRIE_PTR(e);
			owned = &s->miss;
			e = ld(owned);
		}
		owner = LEAF_LEN(e);
		if (owner > len) {
			/* the route owner covers the whole array */
			if (owner < (int)(d - bits))
				break;
			i = (i | ((UINT32_C(1) << (d - owner)) - 1)) + 1;
			continue;
		}
		if (!exact || owner == len)
			publish(owned, leaf);
		if (s != NULL)
			paint_slots(&s->next, 0, 1, d + 8 * s->len, 0, len, exact,
				    leaf);
		i++;
	}
}

/* Paint below a slot of depth d. */
static void
paint(pctrie_slot_t *slot, unsigned int d, int len, bool exact, uint64_t leaf)
{
	paint_slots(slot, 0, 1, d, 0, len, exact, leaf);
}

/*
 * Paint the slots of a group, of depth d, covered by a route that ends inside
 * its byte.
 */
static void
paint_group(struct pctrie_group *g, const uint8_t *k, unsigned int len,
	    unsigned int d, bool exact, uint64_t leaf)
{
	unsigned int first = k[d / 8];

	paint_slots(g->e, first, first + (1u << (d + 8 - len)), d + 8, 8, len,
		    exact, leaf);
}

/* Paint the root slots covered by a route no longer than the root bits. */
static void
paint_root(struct pctrie_tbl *t, const uint8_t *k, unsigned int len, bool exact,
	   uint64_t leaf)
{
	uint32_t first = len != 0 ? pctrie_root_index(t, k) : 0;

	paint_slots(t->root, first, first + (UINT32_C(1) << (t->root_bits - len)),
		    t->root_bits, t->root_bits, len, exact, leaf);
}

/*
 * Adding a route.
 */

/*
 * The entry of a slot of depth d that only holds the route k/len, longer
 * than d: a skip over its whole bytes, then a group when it ends inside a
 * byte. inherit is the leaf of the addresses the route does not cover.
 */
static uint64_t
tail_new(struct rte_fib_pool *p, const uint8_t *k, unsigned int len,
	 unsigned int d, uint64_t inherit, uint64_t leaf)
{
	unsigned int b = d / 8;
	unsigned int n = len / 8 - b;
	uint64_t below = leaf;

	if (len % 8 != 0) {
		struct pctrie_group *g = group_new(p, inherit);
		unsigned int first = k[len / 8];
		unsigned int x;

		for (x = first; x < first + (1u << (8 - len % 8)); x++)
			init(&g->e[x], leaf);
		below = GROUP_ENTRY(g);
	}
	return n > 0 ? skip_new(p, k + b, b, n, inherit, below) : below;
}

/* Number of leading bytes of a skip, at depth d, that the route k/len follows. */
static unsigned int
skip_match(const struct pctrie_skip *s, const uint8_t *k, unsigned int len,
	   unsigned int d)
{
	const uint8_t *bytes = skip_bytes(s, d / 8);
	unsigned int j = 0;

	while (j < s->len && len >= d + 8 * (j + 1) && k[d / 8 + j] == bytes[j])
		j++;
	return j;
}

/*
 * The route k/len follows the first j bytes of the skip s found in a slot of
 * depth d, then leaves it. Replace the skip by:
 *
 *   - two skips, when the route ends between two of its bytes;
 *   - a skip over the first j bytes if any, a group for byte j, and a skip
 *     over the bytes after it if any, when the route ends inside byte j or
 *     has another value for it.
 */
static void
skip_split(struct pctrie_tbl *t, pctrie_slot_t *slot, struct pctrie_skip *s,
	   const uint8_t *k, unsigned int len, unsigned int d, unsigned int j,
	   uint64_t leaf)
{
	struct rte_fib_pool *p = t->pool;
	const uint8_t *bytes = skip_bytes(s, d / 8);
	unsigned int b = d / 8;
	unsigned int dj = d + 8 * j;		/* depth of byte j */
	unsigned int bj = b + j;		/* place of byte j in the key */
	unsigned int rest = s->len - j - 1;	/* skipped bytes after byte j */
	uint64_t miss = ld(&s->miss);
	uint64_t next = ld(&s->next);
	struct pctrie_group *g;
	pctrie_slot_t *below;
	uint64_t after, e;

	if (len == dj) {
		struct pctrie_skip *s2;

		e = skip_new(p, bytes + j, bj, s->len - j, leaf, next);
		s2 = PCTRIE_PTR(e);
		publish(slot, skip_new(p, bytes, b, j, miss, e));
		retire(t, s);
		/* the route also covers what the shorter ones held below */
		paint(&s2->next, d + 8 * s->len, len, false, leaf);
		return;
	}

	g = group_new(p, miss);
	if (len < dj + 8) {
		/* the route ends inside byte j: it may cover the old path */
		unsigned int first = k[bj];
		unsigned int last = first + (1u << (dj + 8 - len)) - 1;
		bool covered = first <= bytes[j] && bytes[j] <= last;
		unsigned int x;

		for (x = first; x <= last; x++)
			init(&g->e[x], leaf);
		below = &g->e[bytes[j]];
		after = next;
		if (rest > 0) {
			after = skip_new(p, bytes + j + 1, bj + 1, rest,
					 covered ? leaf : miss, next);
			below = &((struct pctrie_skip *)PCTRIE_PTR(after))->next;
		}
		init(&g->e[bytes[j]], after);
		if (covered)
			paint(below, d + 8 * s->len, len, false, leaf);
	} else {
		/* the route has another value for byte j: two branches */
		after = next;
		if (rest > 0)
			after = skip_new(p, bytes + j + 1, bj + 1, rest, miss, next);
		init(&g->e[bytes[j]], after);
		init(&g->e[k[bj]], tail_new(p, k, len, dj + 8, miss, leaf));
	}
	e = GROUP_ENTRY(g);
	if (j > 0)
		e = skip_new(p, bytes, b, j, miss, e);
	publish(slot, e);
	retire(t, s);
}

/* Add the route k/len, or change its next hop. */
static int
pctrie_add(struct pctrie_tbl *t, const uint8_t *k, unsigned int len, uint64_t nh)
{
	const uint64_t leaf = LEAF(nh, len);
	pctrie_slot_t *slot;
	unsigned int d;

	if (len <= t->root_bits) {
		paint_root(t, k, len, false, leaf);
		return 0;
	}

	slot = &t->root[pctrie_root_index(t, k)];
	d = t->root_bits;
	for (;;) {
		uint64_t e = ld(slot);

		if (len == d) {
			/* the route ends at this slot */
			paint(slot, d, len, false, leaf);
			return 0;
		}
		if (PCTRIE_TAG(e) == PCTRIE_T_LEAF) {
			if (!add_reserve(t))
				return -ENOSPC;
			publish(slot, tail_new(t->pool, k, len, d, e, leaf));
			return 0;
		}
		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			if (len < d + 8) {
				paint_group(g, k, len, d, false, leaf);
				return 0;
			}
			slot = &g->e[k[d / 8]];
			d += 8;
		} else {
			struct pctrie_skip *s = PCTRIE_PTR(e);
			unsigned int j = skip_match(s, k, len, d);

			if (j < s->len) {
				if (!add_reserve(t))
					return -ENOSPC;
				skip_split(t, slot, s, k, len, d, j, leaf);
				return 0;
			}
			slot = &s->next;
			d += 8 * s->len;
		}
	}
}

/*
 * Deleting a route.
 */

/* A route ends at depth d, right before the skip s found at that depth. */
static bool
route_ends_before(const struct pctrie_skip *s, unsigned int d)
{
	return LEAF_LEN(ld(&s->miss)) == (int)d;
}

/*
 * The entry of a skip over n bytes at byte b of the key. When next is a skip
 * too and no route ends between them, both become one: *merged is then the
 * skip that follows, to retire once the entry is published.
 */
static uint64_t
skip_merged(struct rte_fib_pool *p, const uint8_t *bytes, unsigned int n,
	    unsigned int b, uint64_t miss, uint64_t next,
	    struct pctrie_skip **merged)
{
	uint8_t buf[PCTRIE_KEY_MAX];

	*merged = NULL;
	memcpy(buf, bytes, n);
	if (PCTRIE_TAG(next) == PCTRIE_T_SKIP) {
		struct pctrie_skip *s2 = PCTRIE_PTR(next);

		if (!route_ends_before(s2, 8 * (b + n))) {
			memcpy(buf + n, skip_bytes(s2, b + n), s2->len);
			n += s2->len;
			next = ld(&s2->next);
			*merged = s2;
		}
	}
	return skip_new(p, buf, b, n, miss, next);
}

/* A slot of a group at depth d that a route longer than d goes through. */
static bool
slot_is_branch(uint64_t e, unsigned int d)
{
	return PCTRIE_TAG(e) != PCTRIE_T_LEAF || LEAF_LEN(e) > (int)d;
}

/*
 * After a delete below it, give back to a slot of depth d the shape its
 * routes call for: a group left with one branch becomes a skip, with none it
 * disappears; a skip with nothing left below disappears, and is merged with
 * the skip that follows when no route ends between them any more.
 */
static void
normalize(struct pctrie_tbl *t, pctrie_slot_t *slot, unsigned int d)
{
	struct rte_fib_pool *p = t->pool;
	struct pctrie_skip *merged = NULL;
	uint64_t e = ld(slot);

	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		struct pctrie_group *g = PCTRIE_PTR(e);
		unsigned int branches = 0, branch = 0, x;

		for (x = 0; x < RTE_DIM(g->e); x++) {
			if (!slot_is_branch(ld(&g->e[x]), d))
				continue;
			if (++branches == 2)
				return;
			branch = x;
		}
		if (branches == 0) {
			/* every slot holds the same inherited leaf */
			publish(slot, ld(&g->e[0]));
		} else {
			uint8_t byte = branch;

			/* any other slot holds the inherited leaf */
			publish(slot, skip_merged(p, &byte, 1, d / 8,
				ld(&g->e[branch ^ 1]), ld(&g->e[branch]), &merged));
		}
		retire(t, g);
	} else if (PCTRIE_TAG(e) == PCTRIE_T_SKIP) {
		struct pctrie_skip *s = PCTRIE_PTR(e);
		uint64_t next = ld(&s->next);

		if (!slot_is_branch(next, d)) {
			publish(slot, ld(&s->miss));
		} else if (PCTRIE_TAG(next) == PCTRIE_T_SKIP &&
				!route_ends_before(PCTRIE_PTR(next), d + 8 * s->len)) {
			publish(slot, skip_merged(p, skip_bytes(s, d / 8), s->len,
				d / 8, ld(&s->miss), next, &merged));
		} else {
			return;
		}
		retire(t, s);
	}
	if (merged != NULL)
		retire(t, merged);
}

/*
 * Delete the route k/len. parent is the leaf of the longest remaining route
 * that covers it, or the leaf of the default next hop.
 */
static int
pctrie_del(struct pctrie_tbl *t, const uint8_t *k, unsigned int len,
	   uint64_t parent)
{
	pctrie_slot_t *path[PCTRIE_KEY_MAX + 1];
	unsigned int depth[PCTRIE_KEY_MAX + 1];
	unsigned int n = 0, d;
	pctrie_slot_t *slot;

	if (len <= t->root_bits) {
		paint_root(t, k, len, true, parent);
		return 0;
	}
	if (!del_reserve(t))
		return -ENOSPC;

	slot = &t->root[pctrie_root_index(t, k)];
	d = t->root_bits;
	for (;;) {
		uint64_t e = ld(slot);

		path[n] = slot;
		depth[n++] = d;
		if (len == d) {
			paint(slot, d, len, true, parent);
			break;
		}
		if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
			struct pctrie_group *g = PCTRIE_PTR(e);

			if (len < d + 8) {
				paint_group(g, k, len, d, true, parent);
				break;
			}
			slot = &g->e[k[d / 8]];
			d += 8;
		} else if (PCTRIE_TAG(e) == PCTRIE_T_SKIP) {
			struct pctrie_skip *s = PCTRIE_PTR(e);

			if (skip_match(s, k, len, d) < s->len)
				return -ENOENT;
			slot = &s->next;
			d += 8 * s->len;
		} else {
			return -ENOENT;
		}
	}
	/* from the deepest slot up: a node that disappears changes its parent */
	while (n-- > 0)
		normalize(t, path[n], depth[n]);
	return 0;
}

/*
 * Checking a whole table, for the unit tests.
 */

struct check_ctx {
	const struct pctrie_tbl *t;
	struct pctrie_check res;
	bool failed;
};

#define CHECK(ctx, cond, ...) do {				\
	if (!(cond)) {						\
		FIB_LOG(ERR, "PCTRIE check: " __VA_ARGS__);	\
		(ctx)->failed = true;				\
	}							\
} while (0)

static void
check_mix(struct check_ctx *ctx, uint64_t v)
{
	ctx->res.digest = (ctx->res.digest ^ v) * UINT64_C(0x9e3779b97f4a7c15);
	ctx->res.digest ^= ctx->res.digest >> 29;
}

/* The node is in a chunk of the pool that holds nodes of kind k. */
static bool
check_chunk(const struct check_ctx *ctx, const void *node, unsigned int k)
{
	const struct rte_fib_pool *p = ctx->t->pool;
	const struct pctrie_node *n = node;

	return n->chunk < p->nb_chunks && p->chunks[n->chunk].mem != NULL &&
		p->chunks[n->chunk].kind == k;
}

static void
check_slot(struct check_ctx *ctx, uint64_t e, unsigned int d)
{
	unsigned int key_bits = 8 * ctx->t->key_len;
	unsigned int x;

	if (ctx->failed)
		return;
	if (PCTRIE_TAG(e) == PCTRIE_T_LEAF) {
		CHECK(ctx, LEAF_LEN(e) <= (int)d,
			"leaf of a /%d route in a slot of depth %u", LEAF_LEN(e), d);
		check_mix(ctx, e);
	} else if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		const struct pctrie_group *g = PCTRIE_PTR(e);
		unsigned int branches = 0;

		ctx->res.groups++;
		check_mix(ctx, PCTRIE_T_GROUP);
		CHECK(ctx, check_chunk(ctx, g, PCTRIE_K_GROUP),
			"group at depth %u not in a chunk of groups", d);
		CHECK(ctx, d + 8 <= key_bits, "group at depth %u", d);
		for (x = 0; x < RTE_DIM(g->e); x++)
			branches += slot_is_branch(ld(&g->e[x]), d);
		CHECK(ctx, branches >= 2,
			"group at depth %u with %u branch: should be %s",
			d, branches, branches == 0 ? "a leaf" : "a skip");
		for (x = 0; x < RTE_DIM(g->e); x++)
			check_slot(ctx, ld(&g->e[x]), d + 8);
	} else {
		const struct pctrie_skip *s = PCTRIE_PTR(e);
		uint8_t pat[PCTRIE_KEY_MAX], mask[PCTRIE_KEY_MAX];
		unsigned int end = d + 8 * s->len;
		uint64_t miss = ld(&s->miss), next = ld(&s->next);

		ctx->res.skips++;
		check_mix(ctx, PCTRIE_T_SKIP | (uint64_t)s->len << 8);
		CHECK(ctx, check_chunk(ctx, s, PCTRIE_K_SKIP),
			"skip at depth %u not in a chunk of skips", d);
		CHECK(ctx, s->len >= 1 && end <= key_bits,
			"skip of %u bytes at depth %u", s->len, d);
		if (ctx->failed)
			return;
		memcpy(pat, s->pat, sizeof(pat));
		memcpy(mask, s->mask, sizeof(mask));
		for (x = 0; x < PCTRIE_KEY_MAX; x++) {
			bool in = x >= d / 8 && x < end / 8;

			CHECK(ctx, mask[x] == (in ? 0xff : 0) && (in || pat[x] == 0),
				"skip at depth %u: bad mask or pattern at byte %u", d, x);
			if (in)
				check_mix(ctx, pat[x]);
		}
		CHECK(ctx, PCTRIE_TAG(miss) == PCTRIE_T_LEAF && LEAF_LEN(miss) <= (int)d,
			"skip at depth %u: bad miss entry", d);
		check_mix(ctx, miss);
		CHECK(ctx, slot_is_branch(next, d),
			"skip at depth %u with nothing below", d);
		CHECK(ctx, PCTRIE_TAG(next) != PCTRIE_T_LEAF || LEAF_LEN(next) == (int)end,
			"skip at depth %u: a /%d route ends inside it", d, LEAF_LEN(next));
		if (PCTRIE_TAG(next) == PCTRIE_T_SKIP) {
			const struct pctrie_skip *s2 = PCTRIE_PTR(next);

			CHECK(ctx, route_ends_before(s2, end),
				"skip at depth %u not merged with the next one", d);
		}
		check_slot(ctx, next, end);
	}
}

static void
check_table(struct check_ctx *ctx)
{
	const struct pctrie_tbl *t = ctx->t;
	uint64_t groups = t->all[PCTRIE_K_GROUP], skips = t->all[PCTRIE_K_SKIP];
	uint32_t i;

	for (i = 0; i < UINT32_C(1) << t->root_bits; i++)
		check_slot(ctx, ld(&t->root[i]), t->root_bits);
	ctx->res.all_groups = groups;
	ctx->res.all_skips = skips;
	/* the routes shown are a subset of all of them, or all of them */
	if (t->hide)
		CHECK(ctx, ctx->res.groups <= groups &&
			ctx->res.skips <= groups + skips,
			"%" PRIu64 " groups and %" PRIu64 " skips in the table, more "
			"than with all the routes (%" PRIu64 " and %" PRIu64 ")",
			ctx->res.groups, ctx->res.skips, groups, skips);
	else
		CHECK(ctx, ctx->res.groups == groups && ctx->res.skips == skips,
			"%" PRIu64 " groups and %" PRIu64 " skips in the table, %"
			PRIu64 " and %" PRIu64 " counted",
			ctx->res.groups, ctx->res.skips, groups, skips);
}

/* The free nodes of each chunk, and the counters of the pool about them. */
static void
check_chunks(struct check_ctx *ctx, const struct rte_fib_pool *p)
{
	uint32_t first[PCTRIE_KINDS] = { UINT32_MAX, UINT32_MAX };
	uint32_t empty[PCTRIE_KINDS] = { 0 }, live[PCTRIE_KINDS] = { 0 };
	uint64_t n_free[PCTRIE_KINDS] = { 0 };
	unsigned int k;
	uint32_t i;

	for (i = 0; i < p->nb_chunks; i++) {
		const struct pctrie_chunk *c = &p->chunks[i];
		const union pctrie_link *l;
		uint32_t n = 0;

		if (c->mem == NULL)
			continue;
		k = c->kind;
		live[k]++;
		for (l = c->free; l != NULL && n <= per_chunk(k); l = l->free_next) {
			CHECK(ctx, (const uint8_t *)l >= c->mem &&
				(const uint8_t *)l < c->mem + PCTRIE_CHUNK_SIZE &&
				((const struct pctrie_node *)l)->chunk == i,
				"chunk %u: free node of another chunk", i);
			n++;
		}
		CHECK(ctx, n == c->n_free, "chunk %u: %u free nodes, %u counted",
			i, n, c->n_free);
		n_free[k] += n;
		empty[k] += n == per_chunk(k);
		if (n != 0 && first[k] == UINT32_MAX)
			first[k] = i;
	}
	CHECK(ctx, p->nb_chunks == 0 || p->chunks[p->nb_chunks - 1].mem != NULL,
		"chunk entries left after the last chunk");
	CHECK(ctx, live[0] + live[1] == p->live_chunks, "%u chunks, %u counted",
		live[0] + live[1], p->live_chunks);
	for (k = 0; k < PCTRIE_KINDS; k++) {
		const struct pctrie_nodes *n = &p->kind[k];

		CHECK(ctx, live[k] * per_chunk(k) == n->total,
			"kind %u: nodes of the chunks not counted by the pool", k);
		CHECK(ctx, n_free[k] == n->n_free,
			"kind %u: free nodes not counted by the pool", k);
		CHECK(ctx, empty[k] == n->n_empty,
			"kind %u: empty chunks not counted by the pool", k);
		CHECK(ctx, first[k] == n->first_free,
			"kind %u: first chunk with free nodes lost", k);
	}
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_fib_pctrie_check)
int
rte_fib_pctrie_check(void *dp, struct pctrie_check *res)
{
	const struct pctrie_tbl *t = dp;
	struct rte_fib_pool *p = t->pool;
	const struct pctrie_nodes *g = &p->kind[PCTRIE_K_GROUP];
	const struct pctrie_nodes *s = &p->kind[PCTRIE_K_SKIP];
	struct check_ctx ctx = { .t = t };
	struct check_ctx all = { .t = t };
	const struct pctrie_tbl *u;

	TAILQ_FOREACH(u, &p->tables, next) {
		struct check_ctx one = { .t = u };

		check_table(&one);
		all.res.groups += one.res.groups;
		all.res.skips += one.res.skips;
		all.res.all_groups += one.res.all_groups;
		all.res.all_skips += one.res.all_skips;
		all.failed |= one.failed;
		if (u == t)
			ctx = one;
	}
	CHECK(&all, ctx.t == t, "table not in its pool");
	all.res.waiting = rte_rcu_qsbr_list_count(&p->wait);
	CHECK(&all, all.res.groups == g->used && all.res.skips == s->used,
		"%" PRIu64 " groups and %" PRIu64 " skips in the tables, "
		"%" PRIu64 " and %" PRIu64 " counted by the pool",
		all.res.groups, all.res.skips, g->used, s->used);
	CHECK(&all, all.res.waiting == g->waiting + s->waiting,
		"%" PRIu64 " nodes waiting, %" PRIu64 " counted by the pool",
		all.res.waiting, g->waiting + s->waiting);
	CHECK(&all, g->used + g->n_free + g->waiting == g->total,
		"groups lost: %" PRIu64 " used, %u free, %" PRIu64 " waiting, "
		"%" PRIu64 " in the pool",
		g->used, g->n_free, g->waiting, g->total);
	CHECK(&all, all.res.all_groups == g->all && all.res.all_skips == s->all,
		"nodes of all the routes not counted by the pool");
	CHECK(&all, g->total >= g->all && s->total >= g->all + s->all,
		"%" PRIu64 " groups and %" PRIu64 " skips owned for %" PRIu64
		" groups and %" PRIu64 " skips of all the routes: updates may fail",
		g->total, s->total, g->all, s->all);
	CHECK(&all, s->used + s->n_free + s->waiting == s->total,
		"skips lost: %" PRIu64 " used, %u free, %" PRIu64 " waiting, "
		"%" PRIu64 " in the pool",
		s->used, s->n_free, s->waiting, s->total);
	check_chunks(&all, p);
	ctx.res.waiting = all.res.waiting;
	ctx.res.free_groups = g->n_free;
	ctx.res.free_skips = s->n_free;
	if (res != NULL)
		*res = ctx.res;
	return all.failed ? -EINVAL : 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_fib_pctrie_write_all)
void
rte_fib_pctrie_write_all(void *dp)
{
	struct pctrie_tbl *t = dp;

	t->hide = false;
}

/*
 * Pool.
 */

struct rte_fib_pool *
pctrie_pool_create(const char *name, int socket_id, size_t max_size)
{
	struct rte_fib_pool *p;
	unsigned int k;

	RTE_BUILD_BUG_ON(sizeof(struct pctrie_skip) != RTE_CACHE_LINE_MIN_SIZE);
	RTE_BUILD_BUG_ON(sizeof(struct pctrie_group) !=
		RTE_CACHE_LINE_MIN_SIZE + 256 * sizeof(pctrie_slot_t));
	RTE_BUILD_BUG_ON(offsetof(struct pctrie_group, link) != 0);
	RTE_BUILD_BUG_ON(offsetof(struct pctrie_skip, link) != 0);
	RTE_BUILD_BUG_ON(offsetof(struct pctrie_group, chunk) !=
		offsetof(struct pctrie_node, chunk));
	RTE_BUILD_BUG_ON(offsetof(struct pctrie_skip, chunk) !=
		offsetof(struct pctrie_node, chunk));
	RTE_BUILD_BUG_ON(RTE_FIB_PCTRIE_MIN_SIZE < 2 * PCTRIE_CHUNK_SIZE);

	if (max_size != 0 && max_size < RTE_FIB_PCTRIE_MIN_SIZE) {
		rte_errno = EINVAL;
		return NULL;
	}
	p = rte_zmalloc_socket(name, sizeof(*p), RTE_CACHE_LINE_SIZE, socket_id);
	if (p == NULL) {
		rte_errno = ENOMEM;
		return NULL;
	}
	p->type = RTE_FIB_POOL_PCTRIE;
	p->socket_id = socket_id;
	p->max_size = max_size;
	for (k = 0; k < PCTRIE_KINDS; k++)
		p->kind[k].first_free = UINT32_MAX;
	p->refcnt = 1;
	TAILQ_INIT(&p->tables);
	rte_rcu_qsbr_list_init(&p->wait, NULL, wait_done, p);
	return p;
}

void
pctrie_pool_release(struct rte_fib_pool *p)
{
	if (--p->refcnt != 0)
		return;
	while (p->nb_chunks > 0)
		rte_free(p->chunks[--p->nb_chunks].mem);
	rte_free(p->chunks);
	rte_free(p);
}

void
pctrie_pool_get_stats(struct rte_fib_pool *p, struct rte_fib_pool_stats *stats)
{
	unsigned int k;

	stats->used = 0;
	stats->waiting = 0;
	stats->reserved = 0;
	for (k = 0; k < PCTRIE_KINDS; k++) {
		stats->used += p->kind[k].used * node_size[k];
		stats->waiting += p->kind[k].waiting * node_size[k];
		/* nothing is kept while no route takes a node */
		if (p->kind[PCTRIE_K_GROUP].all + p->kind[PCTRIE_K_SKIP].all != 0)
			stats->reserved += kept(p, k) * node_size[k];
	}
	stats->size = (size_t)p->live_chunks * PCTRIE_CHUNK_SIZE;
	stats->max_size = p->max_size;
}

/*
 * Table.
 */

struct pctrie_tbl *
pctrie_create(const char *name, int socket_id,
	      const struct rte_fib_pctrie_conf *conf, uint8_t key_len,
	      uint64_t def_nh)
{
	static const struct rte_fib_pctrie_conf defaults;
	uint8_t root_bits = PCTRIE_DEFAULT_ROOT_BITS;
	struct rte_fib_pool *pool;
	struct pctrie_tbl *t;
	uint32_t i;

	if (conf == NULL)
		conf = &defaults;
	if (conf->root_bits != 0)
		root_bits = conf->root_bits;
	/* a shared pool has its own size */
	if ((conf->pool != NULL && (conf->max_size != 0 ||
			conf->pool->type != RTE_FIB_POOL_PCTRIE)) ||
			(root_bits != 8 && root_bits != 16 && root_bits != 24) ||
			conf->flags != 0 || def_nh > PCTRIE_MAX_NH) {
		rte_errno = EINVAL;
		return NULL;
	}

	t = rte_zmalloc_socket(name, sizeof(*t) + (sizeof(*t->root) << root_bits),
			       RTE_CACHE_LINE_SIZE, socket_id);
	if (t == NULL) {
		rte_errno = ENOMEM;
		return NULL;
	}
	if (conf->pool != NULL) {
		pool = conf->pool;
		pool->refcnt++;
	} else {
		/* a pool of its own, freed with the table */
		pool = pctrie_pool_create(name, socket_id, conf->max_size);
		if (pool == NULL) {
			rte_free(t);
			return NULL;
		}
	}

	t->pool = pool;
	t->root_bits = root_bits;
	t->root_shift = 32 - root_bits;
	t->root_bytes = root_bits / 8;
	t->key_len = key_len;
	t->def_nh = def_nh;
	t->hide = true;
	for (i = 0; i < UINT32_C(1) << root_bits; i++)
		init(&t->root[i], LEAF(def_nh, -1));
	TAILQ_INSERT_TAIL(&pool->tables, t, next);
	return t;
}

/* The caller guarantees that no lookup uses the table any more. */
void
pctrie_free(void *dp)
{
	struct pctrie_tbl *t = dp;
	struct rte_fib_pool *p;
	unsigned int k;
	uint32_t i;

	if (t == NULL)
		return;
	p = t->pool;
	TAILQ_REMOVE(&p->tables, t, next);
	for (k = 0; k < PCTRIE_KINDS; k++)
		p->kind[k].all -= t->all[k];
	/* no lookup can reach its nodes */
	for (i = 0; i < UINT32_C(1) << t->root_bits; i++)
		free_below(p, ld(&t->root[i]));
	/* no lookup can reach the removed nodes of a pool without tables */
	if (TAILQ_EMPTY(&p->tables)) {
		rte_rcu_qsbr_list_drain(&p->wait);
		rte_rcu_qsbr_list_init(&p->wait, NULL, wait_done, p);
		p->v = NULL;
	}
	pool_shrink(p);
	pctrie_pool_release(p);
	rte_free(t);
}

int
pctrie_rcu_qsbr_add(struct pctrie_tbl *t, struct rte_rcu_qsbr *v, bool sync)
{
	struct rte_fib_pool *p = t->pool;

	if (v == NULL)
		return -EINVAL;
	if (t->v != NULL)
		return -EEXIST;
	if (p->v != NULL && p->v != v)
		return -EINVAL;
	if (p->v == NULL) {
		/* no lookup was declared so far: the removed nodes are free */
		rte_rcu_qsbr_list_drain(&p->wait);
		rte_rcu_qsbr_list_init(&p->wait, v, wait_done, p);
		p->v = v;
	}
	t->v = v;
	t->rcu_sync = sync;
	return 0;
}

/*
 * Lookup.
 */

#define PREFETCH_AHEAD	15U
/* Lookups an IPv6 bulk lookup walks together. */
#define LOOKUP_BATCH	16U
/* Fewer IPv6 lookups than that walk one after the other. */
#define LOOKUP_ALONE	4U

/* An IPv4 address, in host byte order, as a key. */
static inline void
key_from_ip4(uint8_t key[PCTRIE_KEY_MAX], uint32_t ip)
{
	uint32_t be = rte_cpu_to_be_32(ip);

	memset(key, 0, PCTRIE_KEY_MAX);
	memcpy(key, &be, sizeof(be));
}

/*
 * The table of the lookup i: its own in a lookup across tables, where dps
 * holds one table per address, or the only one.
 */
static inline const struct pctrie_tbl *
lookup_tbl(const struct pctrie_tbl *t, void * const *dps, unsigned int i)
{
	return dps != NULL ? dps[i] : t;
}

/*
 * The IPv4 addresses that neither the root nor one group resolves: b is the
 * number of key bytes the root reads.
 */
static __rte_noinline uint64_t
walk_ip4(uint64_t e, uint32_t ip, unsigned int b)
{
	uint8_t key[PCTRIE_KEY_MAX];

	key_from_ip4(key, ip);
	while (PCTRIE_TAG(e) != PCTRIE_T_LEAF)
		e = pctrie_step(e, key, &b);
	return PCTRIE_NH(e);
}

/*
 * The entry of ip in the root, or the leaf of the group below it: most IPv4
 * addresses are resolved by the root entry, most of the others by one group
 * below it, like the two tables of DIR24_8.
 */
static inline uint64_t
lookup4_entry(const pctrie_slot_t *root, uint8_t shift, uint32_t ip)
{
	uint64_t e = pctrie_load(&root[ip >> shift]);

	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		const struct pctrie_group *g = PCTRIE_PTR(e);
		uint64_t e2 = pctrie_load(&g->e[(ip >> (shift - 8)) & 0xff]);

		if (likely(PCTRIE_TAG(e2) == PCTRIE_T_LEAF))
			e = e2;
	}
	return e;
}

/* walk_ip4() for a single address, called last: its caller needs no frame. */
static __rte_noinline void
walk_one_ip4(const struct pctrie_tbl *t, uint64_t e, uint32_t ip,
	     uint64_t *next_hop)
{
	*next_hop = walk_ip4(e, ip, t->root_bytes);
}

/*
 * A single address: no prefetch, which the read would follow at once, and no
 * frame, so that the lookups of successive calls overlap as much as they can.
 */
static inline void
lookup_one4(const struct pctrie_tbl *t, uint32_t ip, uint64_t *next_hop)
{
	uint64_t e = lookup4_entry(t->root, t->root_shift, ip);

	if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
		*next_hop = PCTRIE_NH(e);
	else
		walk_one_ip4(t, e, ip, next_hop);
}

/*
 * Several addresses, whose root entries are prefetched 15 lookups ahead. The
 * roots have 32 - shift bits. The root of a table sits at a fixed place of
 * it: across tables too, the root entry of an address is the first read.
 */
static inline void
lookup_bulk4(const struct pctrie_tbl *t, void * const *dps, const uint32_t *ips,
	     uint64_t *next_hops, const unsigned int n, const uint8_t shift,
	     const bool be)
{
	const unsigned int ahead = RTE_MIN(PREFETCH_AHEAD, n);
	unsigned int i;
	uint64_t e;
	uint32_t ip;

	for (i = 0; i < ahead; i++) {
		ip = be ? rte_be_to_cpu_32(ips[i]) : ips[i];
		rte_prefetch0(&lookup_tbl(t, dps, i)->root[ip >> shift]);
	}
	for (i = 0; i < n; i++) {
		if (i + ahead < n) {
			ip = be ? rte_be_to_cpu_32(ips[i + ahead]) : ips[i + ahead];
			rte_prefetch0(&lookup_tbl(t, dps, i + ahead)->root[ip >> shift]);
		}
		ip = be ? rte_be_to_cpu_32(ips[i]) : ips[i];
		e = lookup4_entry(lookup_tbl(t, dps, i)->root, shift, ip);
		if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
			next_hops[i] = PCTRIE_NH(e);
		else
			next_hops[i] = walk_ip4(e, ip, (32 - shift) / 8);
	}
}

/* Several addresses, in a function apart: lookup_one4() needs no frame. */
static __rte_noinline void
lookup_many4(const struct pctrie_tbl *t, const uint32_t *ips,
	     uint64_t *next_hops, const unsigned int n)
{
	lookup_bulk4(t, NULL, ips, next_hops, n, t->root_shift, false);
}

static __rte_noinline void
lookup_many4_be(const struct pctrie_tbl *t, const uint32_t *ips,
		uint64_t *next_hops, const unsigned int n)
{
	lookup_bulk4(t, NULL, ips, next_hops, n, t->root_shift, true);
}

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n)
{
	if (n == 1)
		lookup_one4(dp, ips[0], next_hops);
	else
		lookup_many4(dp, ips, next_hops, n);
}

void
pctrie_lookup_bulk4_be(void *dp, const uint32_t *ips, uint64_t *next_hops,
		       const unsigned int n)
{
	if (n == 1)
		lookup_one4(dp, rte_be_to_cpu_32(ips[0]), next_hops);
	else
		lookup_many4_be(dp, ips, next_hops, n);
}

/* Prefetch the slot or the skip that pctrie_step() reads for the entry e. */
static inline void
prefetch_step(uint64_t e, const uint8_t *key, unsigned int b)
{
	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		const struct pctrie_group *g = PCTRIE_PTR(e);

		rte_prefetch0(&g->e[key[b]]);
	} else if (PCTRIE_TAG(e) == PCTRIE_T_SKIP) {
		rte_prefetch0(PCTRIE_PTR(e));
	}
}

/* The root slot of the lookup i, in roots of 32 - shift bits. */
static inline const pctrie_slot_t *
root_slot6(const struct pctrie_tbl *t, void * const *dps, unsigned int i,
	   const uint8_t *key, uint8_t shift)
{
	uint32_t v;

	memcpy(&v, key, sizeof(v));
	return &lookup_tbl(t, dps, i)->root[rte_be_to_cpu_32(v) >> shift];
}

/*
 * The IPv6 lookups walk by batches: each round moves every walk of the batch
 * one node down and prefetches the node it reads next, so that the cache
 * misses of the walks overlap instead of following each other. The roots have
 * 32 - shift bits, and a table is only read for its root entry.
 */
static inline void
lookup_batches6(const struct pctrie_tbl *t, void * const *dps,
		const struct rte_ipv6_addr *ips, uint64_t *next_hops,
		const unsigned int n, const uint8_t shift)
{
	const unsigned int root_bytes = (32 - shift) / 8;
	/* entry, next key byte and lookup of the walks not done */
	uint64_t e[LOOKUP_BATCH];
	unsigned int b[LOOKUP_BATCH];
	unsigned int idx[LOOKUP_BATCH];
	unsigned int base, end, i, j, k, nw;

	for (i = 0; i < RTE_MIN(LOOKUP_BATCH, n); i++)
		rte_prefetch0(root_slot6(t, dps, i, ips[i].a, shift));
	for (base = 0; base < n; base += LOOKUP_BATCH) {
		end = RTE_MIN(base + LOOKUP_BATCH, n);
		/* the root entries of the next batch */
		for (i = end; i < RTE_MIN(end + LOOKUP_BATCH, n); i++)
			rte_prefetch0(root_slot6(t, dps, i, ips[i].a, shift));
		nw = 0;
		for (i = base; i < end; i++) {
			const uint8_t *key = ips[i].a;
			uint64_t x = pctrie_load(root_slot6(t, dps, i, key, shift));

			if (PCTRIE_TAG(x) == PCTRIE_T_LEAF) {
				next_hops[i] = PCTRIE_NH(x);
				continue;
			}
			prefetch_step(x, key, root_bytes);
			e[nw] = x;
			b[nw] = root_bytes;
			idx[nw++] = i;
		}
		while (nw > 0) {
			for (j = 0, k = 0; j < nw; j++) {
				const uint8_t *key = ips[idx[j]].a;
				unsigned int bb = b[j];
				uint64_t x = pctrie_step(e[j], key, &bb);

				if (PCTRIE_TAG(x) == PCTRIE_T_LEAF) {
					next_hops[idx[j]] = PCTRIE_NH(x);
					continue;
				}
				prefetch_step(x, key, bb);
				e[k] = x;
				b[k] = bb;
				idx[k++] = idx[j];
			}
			nw = k;
		}
	}
}

static __rte_noinline void
lookup_bulk6(const struct pctrie_tbl *t, const struct rte_ipv6_addr *ips,
	     uint64_t *next_hops, const unsigned int n)
{
	lookup_batches6(t, NULL, ips, next_hops, n, t->root_shift);
}

static inline uint64_t
lookup_one6(const struct pctrie_tbl *t, const uint8_t *key)
{
	return pctrie_walk(t, pctrie_load(&t->root[pctrie_root_index(t, key)]),
			   key);
}

/*
 * A few addresses have too few walks to overlap for the batches to pay: they
 * walk one after the other, in a function apart.
 */
static __rte_noinline void
lookup_few6(const struct pctrie_tbl *t, const struct rte_ipv6_addr *ips,
	    uint64_t *next_hops, const unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		next_hops[i] = lookup_one6(t, ips[i].a);
}

/*
 * A single address walks with no frame, so that the walks of successive
 * calls overlap as much as they can.
 */
void
pctrie_lookup_bulk6(void *dp, const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n)
{
	const struct pctrie_tbl *t = dp;

	if (n == 1)
		next_hops[0] = lookup_one6(t, ips[0].a);
	else if (n < LOOKUP_ALONE)
		lookup_few6(t, ips, next_hops, n);
	else
		lookup_bulk6(t, ips, next_hops, n);
}

/*
 * Lookups across the tables of a group, which have the same root size: the
 * address i is looked up in the table dps[i].
 */
#define GROUP_LOOKUP4(bits, name, be)					\
static void								\
name(void * const *dps, const uint32_t *ips, uint64_t *next_hops,	\
	const unsigned int n)						\
{									\
	lookup_bulk4(NULL, dps, ips, next_hops, n, 32 - (bits), be);	\
}

GROUP_LOOKUP4(8, group_lookup4_8, false)
GROUP_LOOKUP4(16, group_lookup4_16, false)
GROUP_LOOKUP4(24, group_lookup4_24, false)
GROUP_LOOKUP4(8, group_lookup4_8_be, true)
GROUP_LOOKUP4(16, group_lookup4_16_be, true)
GROUP_LOOKUP4(24, group_lookup4_24_be, true)

#define GROUP_LOOKUP6(bits, name)					\
static void								\
name(void * const *dps, const struct rte_ipv6_addr *ips,		\
	uint64_t *next_hops, const unsigned int n)			\
{									\
	lookup_batches6(NULL, dps, ips, next_hops, n, 32 - (bits));	\
}

GROUP_LOOKUP6(8, group_lookup6_8)
GROUP_LOOKUP6(16, group_lookup6_16)
GROUP_LOOKUP6(24, group_lookup6_24)

pctrie_group_lookup4_t
pctrie_group_lookup4(uint8_t root_bits, bool be)
{
	switch (root_bits) {
	case 8:
		return be ? group_lookup4_8_be : group_lookup4_8;
	case 16:
		return be ? group_lookup4_16_be : group_lookup4_16;
	case 24:
		return be ? group_lookup4_24_be : group_lookup4_24;
	default:
		return NULL;
	}
}

pctrie_group_lookup6_t
pctrie_group_lookup6(uint8_t root_bits)
{
	switch (root_bits) {
	case 8:
		return group_lookup6_8;
	case 16:
		return group_lookup6_16;
	case 24:
		return group_lookup6_24;
	default:
		return NULL;
	}
}

/*
 * Routes.
 *
 * The RIB of the FIB holds all the routes. A route that has the next hop of
 * its covering route is hidden: it is not written to the table, since the
 * lookups find that next hop above it. The table holds the visible routes.
 */

/* The RIB of a FIB, used through keys of address bytes in network order. */
struct rib {
	struct rte_rib *v4;
	struct rte_rib6 *v6;
};

struct route {
	void *node;
	uint8_t key[PCTRIE_KEY_MAX];
	uint8_t len;
	uint64_t nh;
};

static uint32_t
key_to_ip4(const uint8_t *key)
{
	uint32_t be;

	memcpy(&be, key, sizeof(be));
	return rte_be_to_cpu_32(be);
}

static void
rib_route(const struct rib *r, void *node, struct route *rt)
{
	memset(rt, 0, sizeof(*rt));
	rt->node = node;
	if (r->v6 != NULL) {
		struct rte_ipv6_addr ip;

		rte_rib6_get_ip(node, &ip);
		memcpy(rt->key, ip.a, sizeof(ip.a));
		rte_rib6_get_depth(node, &rt->len);
		rte_rib6_get_nh(node, &rt->nh);
	} else {
		uint32_t ip;

		rte_rib_get_ip(node, &ip);
		key_from_ip4(rt->key, ip);
		rte_rib_get_depth(node, &rt->len);
		rte_rib_get_nh(node, &rt->nh);
	}
}

static void *
rib_find(const struct rib *r, const uint8_t *key, unsigned int len)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL)
		return rte_rib_lookup_exact(r->v4, key_to_ip4(key), len);
	memcpy(ip.a, key, sizeof(ip.a));
	return rte_rib6_lookup_exact(r->v6, &ip, len);
}

static void *
rib_insert(const struct rib *r, const uint8_t *key, uint8_t len, uint64_t nh)
{
	struct rte_ipv6_addr ip;
	void *node;

	if (r->v6 == NULL) {
		node = rte_rib_insert(r->v4, key_to_ip4(key), len);
		if (node != NULL)
			rte_rib_set_nh(node, nh);
		return node;
	}
	memcpy(ip.a, key, sizeof(ip.a));
	node = rte_rib6_insert(r->v6, &ip, len);
	if (node != NULL)
		rte_rib6_set_nh(node, nh);
	return node;
}

static void
rib_remove(const struct rib *r, const uint8_t *key, uint8_t len)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL) {
		rte_rib_remove(r->v4, key_to_ip4(key), len);
		return;
	}
	memcpy(ip.a, key, sizeof(ip.a));
	rte_rib6_remove(r->v6, &ip, len);
}

static void
rib_set_nh(const struct rib *r, void *node, uint64_t nh)
{
	if (r->v6 == NULL)
		rte_rib_set_nh(node, nh);
	else
		rte_rib6_set_nh(node, nh);
}

/* The covering route of a route, the longest one shorter than it. */
static bool
rib_parent(const struct rib *r, void *node, struct route *parent)
{
	void *p = r->v6 == NULL ? (void *)rte_rib_lookup_parent(node) :
		(void *)rte_rib6_lookup_parent(node);

	if (p == NULL)
		return false;
	rib_route(r, p, parent);
	return true;
}

/* The routes covered by a route and by no other route between: its children. */
static void *
rib_next_child(const struct rib *r, const struct route *rt, void *last)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL)
		return rte_rib_get_nxt(r->v4, key_to_ip4(rt->key), rt->len, last,
				       RTE_RIB_GET_NXT_COVER);
	memcpy(ip.a, rt->key, sizeof(ip.a));
	return rte_rib6_get_nxt(r->v6, &ip, rt->len, last, RTE_RIB6_GET_NXT_COVER);
}

/*
 * Length of the common prefix of the routes strictly longer than depth within
 * key/depth, or -1 for none.
 */
static int
rib_below(const struct rib *r, const uint8_t *key, unsigned int depth)
{
	struct rte_ipv6_addr ip;

	if (r->v6 == NULL)
		return rte_rib_get_below(r->v4, key_to_ip4(key), depth, NULL);
	memcpy(ip.a, key, sizeof(ip.a));
	return rte_rib6_get_below(r->v6, &ip, depth, NULL);
}

/* What the RIB tells about one slot on the path of a key. */
struct below {
	int len;	/* what rib_below() returns for the slot */
	bool route;	/* a route ends at the slot */
	uint8_t rep[PCTRIE_KEY_MAX];	/* a key with that common prefix, when len is not -1 */
};

/*
 * The slots of a route of length len: those on its path from the root, and
 * the one where it ends when routes can go on below it.
 */
static unsigned int
path_slots(const struct pctrie_tbl *t, unsigned int len)
{
	unsigned int n;

	if (len <= t->root_bits)
		return 0;
	n = (len - t->root_bits + 7) / 8;
	if ((len - t->root_bits) % 8 == 0 && len < 8u * t->key_len)
		n++;
	return n;
}

/* Ask the RIB about the first n slots on the path of a key, in one walk. */
static void
rib_path(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	 unsigned int n, struct below *b)
{
	struct rte_rib6_below b6[PCTRIE_KEY_MAX];
	struct rte_rib_below b4[PCTRIE_KEY_MAX];
	struct rte_ipv6_addr ip;
	unsigned int i;

	if (r->v6 == NULL) {
		rte_rib_get_below_path(r->v4, key_to_ip4(key), t->root_bits, 8,
				       n, b4);
		for (i = 0; i < n; i++) {
			b[i].len = b4[i].len;
			b[i].route = b4[i].route;
			if (b4[i].len >= 0)
				key_from_ip4(b[i].rep, b4[i].rep);
		}
		return;
	}
	memcpy(ip.a, key, sizeof(ip.a));
	rte_rib6_get_below_path(r->v6, &ip, t->root_bits, 8, n, b6);
	for (i = 0; i < n; i++) {
		b[i].len = b6[i].len;
		b[i].route = b6[i].route;
		if (b6[i].len >= 0)
			memcpy(b[i].rep, b6[i].rep.a, sizeof(b6[i].rep.a));
	}
}

/*
 * Counting the nodes of the table that would hold all the routes.
 *
 * Take the routes strictly longer than d within a slot of depth d (a multiple
 * of 8, from the root bits on). With none, the slot is a leaf. If they do not
 * all share the next byte, or one ends inside it, the slot is a group. Else
 * the slot is part of a skip, and starts one when it is a root slot, when the
 * slot above is not part of a skip, or when a route ends at depth d. The
 * common prefix of the routes below a slot, read from the RIB, tells all.
 * Adding or deleting a route only changes the slots on its path and the slots
 * that followed them in a skip.
 */

/*
 * In the RIB without a route: the slots of its path whose routes share the
 * next byte while the route does not follow it. With the route they become
 * groups, and the slot that followed each in a skip starts one, if it did not.
 * Return how many skips start so.
 */
static int64_t
cut_count(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  unsigned int len, const struct below *b)
{
	unsigned int d = t->root_bits;
	int64_t skips = 0;
	unsigned int i;

	for (i = 0; d < len; i++, d += 8) {
		const uint8_t *rep = b[i].rep;

		if (b[i].len < (int)d + 8)
			continue;
		if (len >= d + 8 && rep[d / 8] == key[d / 8])
			continue;
		if (rib_below(r, rep, d + 8) >= (int)d + 16 &&
				rib_find(r, rep, d + 8) == NULL)
			skips++;
	}
	return skips;
}

/*
 * Count in n[] the nodes of the slots on the path of a route, the i-th one at
 * depth root_bits + 8 * i, with the routes the RIB holds. When the RIB does
 * not hold that route (held false), count out the skips it starts off its
 * path.
 */
static void
path_nodes(const struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	   unsigned int len, bool held, int64_t n[PCTRIE_KINDS])
{
	unsigned int slots = path_slots(t, len);
	struct below b[PCTRIE_KEY_MAX];
	unsigned int d = t->root_bits;
	unsigned int i;

	n[PCTRIE_K_GROUP] = 0;
	n[PCTRIE_K_SKIP] = 0;
	rib_path(t, r, key, slots, b);
	for (i = 0; i < slots && b[i].len >= 0; i++, d += 8) {
		if (b[i].len < (int)d + 8)
			n[PCTRIE_K_GROUP]++;
		/* a route ending at a slot cuts the skip there */
		else if (i == 0 || b[i].route || b[i - 1].len < (int)d)
			n[PCTRIE_K_SKIP]++;
	}
	if (!held)
		n[PCTRIE_K_SKIP] -= cut_count(t, r, key, len, b);
}

/* The nodes of all the routes of a table went from n0 to n1. */
static void
all_count(struct pctrie_tbl *t, const int64_t n0[PCTRIE_KINDS],
	  const int64_t n1[PCTRIE_KINDS])
{
	unsigned int k;

	for (k = 0; k < PCTRIE_KINDS; k++) {
		t->all[k] += n1[k] - n0[k];
		t->pool->kind[k].all += n1[k] - n0[k];
	}
}

/*
 * Hiding.
 */

/* A route below one of that length and next hop (len < 0: none) is hidden. */
static bool
hidden_below(const struct pctrie_tbl *t, int parent_len, uint64_t parent_nh,
	     uint64_t nh)
{
	return t->hide && parent_len >= 0 && parent_nh == nh;
}

static void
parent_of(const struct rib *r, const struct route *rt, int *len, uint64_t *nh)
{
	struct route parent;

	*len = -1;
	*nh = 0;
	if (rib_parent(r, rt->node, &parent)) {
		*len = parent.len;
		*nh = parent.nh;
	}
}

/* The leaf of the first visible route above a route, or of the default. */
static uint64_t
leaf_above(const struct pctrie_tbl *t, const struct rib *r,
	   const struct route *rt)
{
	struct route p, pp;

	if (!rib_parent(r, rt->node, &p))
		return LEAF(t->def_nh, -1);
	/* a hidden route has the next hop of the route above it */
	while (t->hide && rib_parent(r, p.node, &pp) && pp.nh == p.nh)
		p = pp;
	return LEAF(p.nh, p.len);
}

/*
 * The children of a route see above them a route of length len_before and
 * next hop nh_before, then one of len_after and nh_after. Write the children
 * it stops hiding. This is done before the change itself, while the lookups
 * still find their next hop above them, so that it changes nothing for them.
 * Return how many children it starts hiding.
 */
static uint32_t
children_show(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	      int len_before, uint64_t nh_before, int len_after, uint64_t nh_after)
{
	uint32_t hide = 0;
	struct route c;
	void *node = NULL;
	bool before, after;

	/* nothing is hidden below no route */
	if (!t->hide || (len_before < 0 && len_after < 0))
		return 0;
	while ((node = rib_next_child(r, rt, node)) != NULL) {
		rib_route(r, node, &c);
		before = hidden_below(t, len_before, nh_before, c.nh);
		after = hidden_below(t, len_after, nh_after, c.nh);
		if (before && !after)
			/* the pool owns the nodes of all the routes */
			RTE_VERIFY(pctrie_add(t, c.key, c.len, c.nh) == 0);
		hide += !before && after;
	}
	return hide;
}

/*
 * Remove the children it starts hiding, after the change, once the lookups
 * find their next hop above them: leaf is the leaf of that route above. The
 * walk stops once hide children are removed.
 */
static void
children_hide(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	      int len_before, uint64_t nh_before, int len_after, uint64_t nh_after,
	      uint64_t leaf, uint32_t hide)
{
	struct route c;
	void *node = NULL;

	while (hide > 0 && (node = rib_next_child(r, rt, node)) != NULL) {
		rib_route(r, node, &c);
		if (!hidden_below(t, len_before, nh_before, c.nh) &&
				hidden_below(t, len_after, nh_after, c.nh)) {
			RTE_VERIFY(pctrie_del(t, c.key, c.len, leaf) == 0);
			hide--;
		}
	}
}

/* Change the next hop of a route of the RIB. */
static void
route_change(struct pctrie_tbl *t, const struct rib *r, const struct route *rt,
	     uint64_t nh)
{
	bool was_hidden, now_hidden;
	uint32_t hide;
	uint64_t pnh;
	int plen;

	parent_of(r, rt, &plen, &pnh);
	was_hidden = hidden_below(t, plen, pnh, rt->nh);
	now_hidden = hidden_below(t, plen, pnh, nh);

	hide = children_show(t, r, rt, rt->len, rt->nh, rt->len, nh);
	rib_set_nh(r, rt->node, nh);
	if (!now_hidden)
		RTE_VERIFY(pctrie_add(t, rt->key, rt->len, nh) == 0);
	else if (!was_hidden)
		RTE_VERIFY(pctrie_del(t, rt->key, rt->len, leaf_above(t, r, rt)) == 0);
	children_hide(t, r, rt, rt->len, rt->nh, rt->len, nh, now_hidden ?
		leaf_above(t, r, rt) : LEAF(nh, rt->len), hide);
}

/* Add a route to the RIB, or change its next hop. */
static int
route_add(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len, uint64_t nh)
{
	static const uint32_t none[PCTRIE_KINDS];
	int64_t n0[PCTRIE_KINDS], n1[PCTRIE_KINDS];
	struct route rt;
	uint32_t hide;
	uint64_t pnh;
	void *node;
	int plen, ret;

	node = rib_find(r, key, len);
	if (node != NULL) {
		rib_route(r, node, &rt);
		if (rt.nh != nh)
			route_change(t, r, &rt, nh);
		return 0;
	}

	path_nodes(t, r, key, len, false, n0);
	node = rib_insert(r, key, len, nh);
	if (node == NULL)
		return -rte_errno;
	path_nodes(t, r, key, len, true, n1);
	all_count(t, n0, n1);
	/* own the nodes this route may take one day, visible or not */
	ret = path_slots(t, len) != 0 ? pool_reserve(t, none) : 0;
	if (ret != 0) {
		all_count(t, n1, n0);
		rib_remove(r, key, len);
		return ret;
	}

	rib_route(r, node, &rt);
	parent_of(r, &rt, &plen, &pnh);
	hide = children_show(t, r, &rt, plen, pnh, rt.len, nh);
	if (!hidden_below(t, plen, pnh, nh))
		RTE_VERIFY(pctrie_add(t, key, len, nh) == 0);
	children_hide(t, r, &rt, plen, pnh, rt.len, nh,
		hidden_below(t, plen, pnh, nh) ? leaf_above(t, r, &rt) :
		LEAF(nh, len), hide);
	return 0;
}

/* Delete a route from the RIB. */
static int
route_del(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	  uint8_t len)
{
	int64_t n0[PCTRIE_KINDS], n1[PCTRIE_KINDS];
	struct route rt;
	uint64_t pnh, leaf;
	uint32_t hide;
	void *node;
	int plen;

	node = rib_find(r, key, len);
	if (node == NULL)
		return -ENOENT;
	rib_route(r, node, &rt);
	parent_of(r, &rt, &plen, &pnh);
	leaf = leaf_above(t, r, &rt);

	hide = children_show(t, r, &rt, rt.len, rt.nh, plen, pnh);
	if (!hidden_below(t, plen, pnh, rt.nh))
		RTE_VERIFY(pctrie_del(t, key, len, leaf) == 0);
	children_hide(t, r, &rt, rt.len, rt.nh, plen, pnh, leaf, hide);

	path_nodes(t, r, key, len, true, n0);
	rib_remove(r, key, len);
	path_nodes(t, r, key, len, false, n1);
	all_count(t, n0, n1);
	return 0;
}

/*
 * Apply one update: the caller serializes those of all the tables of a pool.
 * The nodes it removed wait for the lookups together, and are free when it
 * returns if its pool has no RCU QSBR variable or if the FIB waits for the
 * lookups. Those of earlier updates are taken back once their lookups are
 * done.
 */
static int
update(struct pctrie_tbl *t, const struct rib *r, const uint8_t *key,
	uint8_t len, bool add, uint64_t nh)
{
	int ret;

	rte_rcu_qsbr_list_reclaim(&t->pool->wait);
	if (add)
		ret = route_add(t, r, key, len, nh);
	else
		ret = route_del(t, r, key, len);
	if (t->pool->v == NULL || t->rcu_sync)
		rte_rcu_qsbr_list_flush(&t->pool->wait);
	else
		rte_rcu_qsbr_list_seal(&t->pool->wait);
	pool_shrink(t->pool);
	return ret;
}

int
pctrie4_modify(struct rte_fib *fib, uint32_t ip, uint8_t depth,
	       uint64_t next_hop, int op)
{
	uint8_t key[PCTRIE_KEY_MAX];
	struct rib r = { 0 };
	struct pctrie_tbl *t;

	if (fib == NULL || depth > RTE_FIB_MAXDEPTH)
		return -EINVAL;
	t = rte_fib_get_dp(fib);
	r.v4 = rte_fib_get_rib(fib);
	RTE_ASSERT(t != NULL && r.v4 != NULL);
	key_from_ip4(key, ip & rte_rib_depth_to_mask(depth));

	switch (op) {
	case RTE_FIB_ADD:
		if (next_hop > PCTRIE_MAX_NH)
			return -EINVAL;
		return update(t, &r, key, depth, true, next_hop);
	case RTE_FIB_DEL:
		return update(t, &r, key, depth, false, 0);
	}
	return -EINVAL;
}

int
pctrie6_modify(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	       uint8_t depth, uint64_t next_hop, int op)
{
	struct rte_ipv6_addr key;
	struct rib r = { 0 };
	struct pctrie_tbl *t;

	if (fib == NULL || ip == NULL || depth > RTE_IPV6_MAX_DEPTH)
		return -EINVAL;
	t = rte_fib6_get_dp(fib);
	r.v6 = rte_fib6_get_rib(fib);
	RTE_ASSERT(t != NULL && r.v6 != NULL);
	key = *ip;
	rte_ipv6_addr_mask(&key, depth);

	switch (op) {
	case RTE_FIB6_ADD:
		if (next_hop > PCTRIE_MAX_NH)
			return -EINVAL;
		return update(t, &r, key.a, depth, true, next_hop);
	case RTE_FIB6_DEL:
		return update(t, &r, key.a, depth, false, 0);
	}
	return -EINVAL;
}
