/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <assert.h>
#include <errno.h>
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

static void
pool_put(struct pctrie_pool *p, void *node)
{
	struct pctrie_node *hdr = node;

	fib_chunks_put(&p->allocs[hdr->kind], &hdr->free, hdr->chunk);
}

void *
pctrie_pool_get(struct pctrie_pool *p, unsigned int kind)
{
	struct fib_chunk_obj *obj;
	struct pctrie_node *node;
	uint32_t chunk;

	obj = fib_chunks_get(&p->allocs[kind], &chunk);

	/* the pool owns pool_min_node_count() nodes of each kind */
	RTE_VERIFY(obj != NULL);
	node = container_of(obj, struct pctrie_node, free);
	node->chunk = chunk;
	node->kind = kind;

	return node;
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

/* A node out of the table is free again: no lookup runs during an update. */
void
pctrie_pool_retire(struct pctrie_pool *p, void *node)
{
	pool_put(p, node);
}

/*
 * The fewest nodes of that kind the pool must own, free or in the table, so
 * that no delete and no next hop change ever lacks one.
 *
 * Deletes leave a subset of the routes. Whatever the subset, its table never
 * has more:
 *
 *   groups      than the groups of the table of all the routes, plus the
 *               routes that can end inside a skip: the first byte of the
 *               skip is a group when only the routes up to the one that
 *               ends after it are left, and no two such groups lead to the
 *               same route
 *   skips       than the groups and the skips of that table together: a
 *               delete may turn groups into a skip
 *   wide skips  than the routes that can end inside a skip: each wide skip
 *               holds the end of one, and no two hold the same
 *
 * The pool owns that much for all the routes, where a wide skip counts as a
 * skip, plus what one add takes before the nodes it replaces are removed,
 * which covers what one delete takes.
 */
static uint64_t
pool_min_node_count(const struct pctrie_pool *p, unsigned int kind)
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
		if (fib_chunks_obj_count(&p->allocs[kind]) < pool_min_node_count(p, kind))
			return kind;

	return PCTRIE_NB_KINDS;
}

/*
 * Take chunks until the pool owns pool_min_node_count() nodes of each kind,
 * before an update changes the table: the writes of the update then never
 * fail.
 * Returns -ENOSPC when the pool is at its limit, -ENOMEM without memory.
 */
int
pctrie_pool_reserve(struct pctrie_pool *p)
{
	unsigned int kind = pool_missing_kind(p);
	int ret;

	while (kind != PCTRIE_NB_KINDS) {
		ret = pool_alloc_chunk(p, kind);
		if (ret != 0)
			return ret;

		kind = pool_missing_kind(p);
	}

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

	return 0;
}

/* The caller guarantees that no lookup uses the nodes any more. */
void
pctrie_pool_free(struct pctrie_pool *p)
{
	unsigned int kind;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		fib_chunks_free(&p->allocs[kind]);
}
