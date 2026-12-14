/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <rte_common.h>
#include <rte_debug.h>

#include <rte_fib_pctrie.h>

#include "pctrie.h"

/*
 * An insert may need a group at the split and another at the prefix end.
 * Three runs may be too short for a skip: the two parts of the old skip
 * and the whole bytes on the new branch. Each then needs one group per byte.
 */
#define MAX_GROUPS_PER_ADD      (2 + 3 * (PCTRIE_SKIP_MIN_BYTES - 1))
#define MAX_SKIPS_PER_ADD       3
#define MAX_WIDE_SKIPS_PER_ADD  2

/* The groups reserved below count one group per chain shorter than a skip. */
static_assert(PCTRIE_SKIP_MIN_BYTES == 2, "reserve the groups of the chains of two bytes and more");

static inline uint64_t
pool_free_count(const struct pctrie_pool *p, unsigned int kind)
{
	return fib_chunks_free_obj_count(&p->allocs[kind]);
}

static size_t
pool_size(const struct pctrie_pool *p)
{
	unsigned int kind;
	size_t size = 0;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		size += fib_chunks_count(&p->allocs[kind]) *
			fib_chunks_chunk_size(&p->allocs[kind]);

	return size;
}

/*
 * Take a chunk from the EAL heap and cut it into free nodes of that kind.
 * Returns -ENOSPC at the limit of the pool, -ENOMEM without memory.
 */
static int
pool_alloc_chunk(struct pctrie_pool *p, unsigned int kind)
{
	if (p->max_size != 0 &&
	    pool_size(p) + fib_chunks_chunk_size(&p->allocs[kind]) > p->max_size)
		return -ENOSPC;

	return fib_chunks_alloc_chunk(&p->allocs[kind]);
}

/*
 * No node of that kind is free. Take back the nodes the lookups are done
 * with, all the removed nodes without lookups, then take a chunk, and wait for
 * the lookups only when no chunk can be taken: the pool owns
 * pctrie_pool_min_node_count() nodes of each kind, so waiting is then enough.
 */
static void
pool_make_free(struct pctrie_pool *p, unsigned int kind)
{
	if (p->v == NULL)
		rte_rcu_qsbr_list_drain(&p->wait);
	else
		rte_rcu_qsbr_list_reclaim(&p->wait);

	if (pool_free_count(p, kind) != 0)
		return;

	if (pool_alloc_chunk(p, kind) != 0)
		rte_rcu_qsbr_list_synchronize(&p->wait, RTE_QSBR_THRID_INVALID);
}

void *
pctrie_pool_get(struct pctrie_pool *p, unsigned int kind)
{
	struct fib_chunk_obj *obj;
	struct pctrie_node *node;
	uint32_t chunk;

	obj = fib_chunks_get(&p->allocs[kind], &chunk);
	if (unlikely(obj == NULL)) {
		pool_make_free(p, kind);
		obj = fib_chunks_get(&p->allocs[kind], &chunk);
	}

	/* the pool owns pctrie_pool_min_node_count() nodes of each kind */
	RTE_VERIFY(obj != NULL);
	node = container_of(obj, struct pctrie_node, free);
	node->chunk = chunk;
	node->kind = kind;

	return node;
}

/* Free a retired node once the lookups are done with it. */
static void
node_free_cb(void *arg, struct rte_rcu_qsbr_list_node *link)
{
	struct pctrie_node *node = container_of(link, struct pctrie_node, link);
	struct pctrie_pool *p = arg;

	p->counts[pctrie_node_kind(node)].nb_waiting--;
	fib_chunks_put(&p->allocs[node->kind], &node->free, node->chunk);
}

/*
 * Give a node back once it is out of the table: lookups may still be going
 * through it, so it only becomes free after they are done.
 */
void
pctrie_pool_retire(struct pctrie_pool *p, void *node)
{
	struct pctrie_node_counts *counts = &p->counts[pctrie_node_kind(node)];
	struct pctrie_node *hdr = node;

	counts->nb_waiting++;
	rte_rcu_qsbr_list_add(&p->wait, &hdr->link);
}

/*
 * The fewest nodes of that kind the pool must own, free, in the table or
 * waiting for the lookups, so that no delete and no next hop change ever
 * lacks one.
 *
 * The table holds a subset of the routes of the FIB: the visible ones, at
 * any point of an update. Whatever the subset, its table never has more:
 *
 *   groups      than the groups of the table of all the routes, plus the
 *               routes that can end inside a skip: the first byte of the
 *               skip is a group when only the routes up to the one that
 *               ends after it are left, and no two such groups lead to the
 *               same route
 *   skips       than the groups and the skips of that table together
 *   wide skips  than the routes that can end inside a skip: each wide skip
 *               holds the end of one, and no two hold the same
 *
 * The pool owns that much, plus what one add takes before the nodes it
 * replaces are removed, which covers what one delete takes.
 */
uint64_t
pctrie_pool_min_node_count(const struct pctrie_pool *p, unsigned int kind)
{
	uint64_t groups = p->counts[PCTRIE_K_GROUP].nb_all;

	if (kind == PCTRIE_K_GROUP)
		return groups + p->nb_inner_ends + MAX_GROUPS_PER_ADD;

	if (kind == PCTRIE_K_WIDE_SKIP)
		return p->nb_inner_ends + MAX_WIDE_SKIPS_PER_ADD;

	return groups + p->counts[PCTRIE_K_SKIP].nb_all + MAX_SKIPS_PER_ADD;
}

/* Return the first node kind below its reserve, or PCTRIE_NB_KINDS. */
static unsigned int
pool_missing_kind(const struct pctrie_pool *p)
{
	unsigned int kind;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		if (fib_chunks_obj_count(&p->allocs[kind]) < pctrie_pool_min_node_count(p, kind))
			return kind;

	return PCTRIE_NB_KINDS;
}

/*
 * Give back the chunks whose nodes are all free, while the pool owns
 * pctrie_pool_min_node_count() nodes of each kind without them. With spare,
 * one chunk of each kind also stays for the next updates, with a margin of
 * half the nodes of a chunk.
 */
static void
pool_shrink(struct pctrie_pool *p, bool spare)
{
	unsigned int kind;
	uint32_t margin;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++) {
		margin = spare ? fib_chunks_objs_per_chunk(&p->allocs[kind]) / 2 : 0;
		fib_chunks_shrink(&p->allocs[kind], pctrie_pool_min_node_count(p, kind) + margin,
				  spare ? 1 : 0);
	}
}

/*
 * Take chunks until the pool owns pctrie_pool_min_node_count() nodes of each
 * kind, before an update changes the table: the writes of the update then
 * never fail. A chunk that cannot be taken is asked for again once the pool
 * has given back the chunks it keeps for later, of any kind.
 * Returns -ENOSPC when the pool is at its limit, -ENOMEM without memory.
 */
int
pctrie_pool_reserve(struct pctrie_pool *p)
{
	unsigned int kind = pool_missing_kind(p);
	int ret;

	while (kind != PCTRIE_NB_KINDS) {
		ret = pool_alloc_chunk(p, kind);
		if (ret != 0) {
			pool_shrink(p, false);
			ret = pool_alloc_chunk(p, kind);
		}

		if (ret != 0)
			return ret;

		kind = pool_missing_kind(p);
	}

	return 0;
}

/* Reclaim retired nodes before reserving space for the update. */
void
pctrie_pool_update_begin(struct pctrie_pool *p)
{
	rte_rcu_qsbr_list_reclaim(&p->wait);
}

/*
 * After an update: the nodes it removed wait for the lookups together, and are
 * free at once when no lookup is declared or when the FIB waits for its
 * lookups. Then the chunks whose nodes are all free are given back.
 */
void
pctrie_pool_update_end(struct pctrie_pool *p)
{
	if (p->v == NULL || p->rcu_sync)
		rte_rcu_qsbr_list_synchronize(&p->wait, RTE_QSBR_THRID_INVALID);
	else
		rte_rcu_qsbr_list_seal(&p->wait);

	pool_shrink(p, true);
}

/* From now on, the removed nodes wait for the lookups of v. */
int
pctrie_pool_rcu_qsbr_add(struct pctrie_pool *p, struct rte_rcu_qsbr *v, bool sync)
{
	if (v == NULL)
		return -EINVAL;

	if (p->v != NULL)
		return -EEXIST;

	/* no lookup was declared so far: the removed nodes are free */
	rte_rcu_qsbr_list_synchronize(&p->wait, RTE_QSBR_THRID_INVALID);
	rte_rcu_qsbr_list_init(&p->wait, v, node_free_cb, p);
	p->v = v;
	p->rcu_sync = sync;

	return 0;
}

/* Set up an empty pool of at most max_size bytes of chunks, 0 for no limit, on that socket. */
int
pctrie_pool_init(struct pctrie_pool *p, int socket_id, size_t max_size)
{
	const struct fib_chunks_conf chunks_conf[PCTRIE_NB_KINDS] = {
		[PCTRIE_K_GROUP] = {
			.socket_id = socket_id,
			.obj_size = sizeof(struct pctrie_group),
			.objs_per_chunk = PCTRIE_GROUPS_PER_CHUNK,
		},
		[PCTRIE_K_SKIP] = {
			.socket_id = socket_id,
			.obj_size = PCTRIE_SKIP_SIZE,
			.objs_per_chunk = PCTRIE_SKIPS_PER_CHUNK,
		},
		[PCTRIE_K_WIDE_SKIP] = {
			.socket_id = socket_id,
			.obj_size = PCTRIE_WIDE_SKIP_SIZE,
			.objs_per_chunk = PCTRIE_WIDE_SKIPS_PER_CHUNK,
		},
	};
	unsigned int kind;
	int ret;

	/* the chunk allocator gives objects by their link: a node starts with it */
	RTE_BUILD_BUG_ON(offsetof(struct pctrie_node, free) != 0);
	RTE_BUILD_BUG_ON(~PCTRIE_PTR_MASK >= RTE_CACHE_LINE_MIN_SIZE);
	RTE_BUILD_BUG_ON(PCTRIE_SKIP_SIZE != RTE_CACHE_LINE_MIN_SIZE);
	RTE_BUILD_BUG_ON(PCTRIE_WIDE_SKIP_SIZE != 3 * RTE_CACHE_LINE_MIN_SIZE);
	RTE_BUILD_BUG_ON(sizeof(struct pctrie_group) !=
			 RTE_CACHE_LINE_MIN_SIZE + PCTRIE_GROUP_SLOTS * sizeof(pctrie_slot_t));
	RTE_BUILD_BUG_ON(RTE_FIB_PCTRIE_MIN_SIZE * PCTRIE_BYTES_PER_KB <
			 PCTRIE_GROUPS_PER_CHUNK * sizeof(struct pctrie_group) +
			 PCTRIE_SKIPS_PER_CHUNK * PCTRIE_SKIP_SIZE +
			 PCTRIE_WIDE_SKIPS_PER_CHUNK * PCTRIE_WIDE_SKIP_SIZE);

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++) {
		ret = fib_chunks_init(&p->allocs[kind], &chunks_conf[kind]);
		if (ret != 0)
			return ret;
	}

	p->max_size = max_size;
	rte_rcu_qsbr_list_init(&p->wait, NULL, node_free_cb, p);

	return 0;
}

/* The caller guarantees that no lookup uses the nodes any more. */
void
pctrie_pool_free(struct pctrie_pool *p)
{
	unsigned int kind;

	rte_rcu_qsbr_list_drain(&p->wait);
	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		fib_chunks_free(&p->allocs[kind]);
}
