/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include <rte_bitset.h>
#include <rte_common.h>

#include "fib_log.h"
#include "pctrie.h"

/* Walk of a whole table, for the unit tests. */

/* The nodes of that kind in the table: those not free. */
static uint64_t
pool_used_count(const struct pctrie_pool *p, unsigned int kind)
{
	return fib_chunks_obj_count(&p->allocs[kind]) - fib_chunks_free_obj_count(&p->allocs[kind]);
}

struct audit_ctx {
	const struct pctrie_tbl *t;
	struct pctrie_audit res;
	/* the nodes reached, by kind: rte_bitsets indexed by audit_index() */
	uint64_t *seen[PCTRIE_NB_KINDS];
	bool digest;    /* res.digest is asked for */
	bool failed;
};

#define CHECK(ctx, cond, ...) do {                              \
	if (!(cond)) {                                          \
		FIB_LOG(ERR, "PCTRIE audit: " __VA_ARGS__);     \
		(ctx)->failed = true;                           \
	}                                                       \
} while (0)

/* Constants mixing the entries of a table into its digest. */
#define DIGEST_MULT             UINT64_C(0x9e3779b97f4a7c15)
#define DIGEST_SHIFT            29

static void
audit_mix(struct audit_ctx *ctx, uint64_t v)
{
	if (!ctx->digest)
		return;

	ctx->res.digest = (ctx->res.digest ^ v) * DIGEST_MULT;
	ctx->res.digest ^= ctx->res.digest >> DIGEST_SHIFT;
}

/* The node is of that kind and in a chunk of the nodes of that kind. */
static bool
audit_chunk(const struct audit_ctx *ctx, const void *node, unsigned int kind)
{
	const struct pctrie_node *hdr = node;

	return hdr->kind == kind &&
	       fib_chunks_is_valid_obj(&ctx->t->pool.allocs[kind], hdr->chunk, node);
}

/* The position of an object of the chunk of index chunk among all the objects. */
static uint64_t
audit_index(const struct fib_chunks *a, uint32_t chunk, const void *obj)
{
	return (uint64_t)chunk * fib_chunks_objs_per_chunk(a) +
	       ((uintptr_t)obj - (uintptr_t)a->chunks[chunk].mem) / a->conf.obj_size;
}

/* Mark a node of a chunk as reached: false when another entry reached it. */
static bool
audit_once(struct audit_ctx *ctx, const void *node, unsigned int kind)
{
	const struct pctrie_node *hdr = node;
	uint64_t i = audit_index(&ctx->t->pool.allocs[kind], hdr->chunk, node);

	if (rte_bitset_test(ctx->seen[kind], i))
		return false;

	rte_bitset_set(ctx->seen[kind], i);
	return true;
}

/* No free node of that kind is in the table. */
static void
audit_free_nodes(struct audit_ctx *ctx, unsigned int kind)
{
	const struct fib_chunks *a = &ctx->t->pool.allocs[kind];
	const struct fib_chunk_obj *o;
	uint32_t c;

	for (c = 0; c < a->chunks_alloc; c++) {
		if (!fib_chunks_is_valid_chunk(a, c))
			continue;

		SLIST_FOREACH(o, &a->chunks[c].free, next)
			CHECK(ctx, !rte_bitset_test(ctx->seen[kind], audit_index(a, c, o)),
			      "free node of kind %u in the table", kind);
	}
}

/* Take the bitsets of the nodes reached, NULL for a kind without chunks. */
static int
audit_seen_alloc(struct audit_ctx *ctx)
{
	const struct fib_chunks *a;
	unsigned int kind;
	uint64_t nb_objs;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++) {
		a = &ctx->t->pool.allocs[kind];
		nb_objs = (uint64_t)a->chunks_alloc * fib_chunks_objs_per_chunk(a);
		if (nb_objs == 0)
			continue;

		ctx->seen[kind] = calloc(RTE_BITSET_NUM_WORDS(nb_objs), sizeof(uint64_t));
		if (ctx->seen[kind] == NULL)
			return -ENOMEM;
	}

	return 0;
}

/* A leaf belongs to a route no longer than the depth of its slot. */
static void
audit_leaf(struct audit_ctx *ctx, uint64_t e, unsigned int depth)
{
	CHECK(ctx, PCTRIE_LEAF_LEN(e) <= (int)depth,
	      "leaf of a /%d route in a slot of depth %u", PCTRIE_LEAF_LEN(e), depth);
	audit_mix(ctx, e);
}

static void
audit_slot(struct audit_ctx *ctx, uint64_t e, unsigned int depth);

/* nb entries at a depth: the leaves at once, the nodes by a walk below them. */
static void
audit_slots(struct audit_ctx *ctx, const pctrie_slot_t *slots, uint32_t nb, unsigned int depth)
{
	uint32_t i;
	uint64_t e;

	for (i = 0; i < nb && !ctx->failed; i++) {
		e = pctrie_load(&slots[i]);
		if (PCTRIE_TAG(e) == PCTRIE_T_LEAF)
			audit_leaf(ctx, e, depth);
		else
			audit_slot(ctx, e, depth);
	}
}

/* The group of the entry e of a slot at a depth, then its slots. */
static void
audit_group(struct audit_ctx *ctx, uint64_t e, unsigned int depth)
{
	unsigned int key_bits = PCTRIE_LEVEL_BITS * ctx->t->key_len;
	const struct pctrie_group *g = PCTRIE_PTR(e);
	unsigned int nb_branches = 0;
	unsigned int i;

	ctx->res.nb_groups++;
	audit_mix(ctx, PCTRIE_T_GROUP);

	/* the entry, and the node before it is read */
	CHECK(ctx, PCTRIE_TAG(e) == PCTRIE_T_GROUP && audit_chunk(ctx, g, PCTRIE_K_GROUP),
	      "group at depth %u not in a chunk of groups", depth);
	CHECK(ctx, depth + PCTRIE_LEVEL_BITS <= key_bits, "group at depth %u", depth);
	if (ctx->failed)
		return;

	CHECK(ctx, audit_once(ctx, g, PCTRIE_K_GROUP), "group at depth %u reached twice", depth);

	/* without a branch, a delete should have compacted it */
	for (i = 0; i < RTE_DIM(g->slots); i++) {
		if (pctrie_slot_is_branch(pctrie_load(&g->slots[i]), depth))
			nb_branches++;
	}

	CHECK(ctx, nb_branches >= 1, "group at depth %u with no branch: should be a leaf",
	      depth);

	audit_slots(ctx, g->slots, RTE_DIM(g->slots), depth + PCTRIE_LEVEL_BITS);
}

/* The node of the entry e of a slot at a depth, then what is below it. */
static void
audit_slot(struct audit_ctx *ctx, uint64_t e, unsigned int depth)
{
	if (ctx->failed)
		return;

	if (PCTRIE_TAG(e) == PCTRIE_T_LEAF)
		audit_leaf(ctx, e, depth);
	else
		audit_group(ctx, e, depth);
}

/*
 * The groups found by the walk against the counter of the pool, and that
 * counter against the count made again from the RIB, nb_all.
 */
static void
audit_counts(struct audit_ctx *ctx, const int64_t nb_all[PCTRIE_NB_KINDS])
{
	const struct pctrie_pool *p = &ctx->t->pool;
	const uint64_t nb_all_groups = p->counts[PCTRIE_K_GROUP].nb_all;
	const struct fib_chunks *groups = &p->allocs[PCTRIE_K_GROUP];
	const struct pctrie_audit *res = &ctx->res;

	/* the counter of all the routes matches the RIB */
	CHECK(ctx, nb_all[PCTRIE_K_GROUP] == (int64_t)nb_all_groups,
	      "%" PRId64 " groups for all the routes of the RIB, %" PRIu64 " counted",
	      nb_all[PCTRIE_K_GROUP], nb_all_groups);

	/* the table holds all the routes */
	CHECK(ctx, res->nb_groups == nb_all_groups,
	      "%" PRIu64 " groups in the table, %" PRIu64 " counted",
	      res->nb_groups, nb_all_groups);

	/* the groups found are those in use, and enough are owned */
	CHECK(ctx, res->nb_groups == pool_used_count(p, PCTRIE_K_GROUP),
	      "%" PRIu64 " groups in the table, %" PRIu64 " counted by the pool",
	      res->nb_groups, pool_used_count(p, PCTRIE_K_GROUP));
	CHECK(ctx, fib_chunks_obj_count(groups) >= nb_all_groups,
	      "%" PRIu64 " groups owned for %" PRIu64 " groups of all the routes: "
	      "updates may fail", fib_chunks_obj_count(groups), nb_all_groups);
}

int
pctrie_table_audit(const struct pctrie_tbl *t, const int64_t nb_all[PCTRIE_NB_KINDS],
		   struct pctrie_audit *res)
{
	struct audit_ctx ctx = { .t = t, .digest = res != NULL };
	const struct pctrie_pool *p = &t->pool;
	unsigned int kind;
	int ret;

	ret = audit_seen_alloc(&ctx);
	if (ret != 0)
		goto out;

	audit_slots(&ctx, t->root, UINT32_C(1) << t->root_bits, t->root_bits);
	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		CHECK(&ctx, fib_chunks_audit(&p->allocs[kind]) == 0,
		      "chunks of the nodes of kind %u", kind);

	/* the checks below need the whole table and sound free lists */
	if (ctx.failed)
		goto out;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		audit_free_nodes(&ctx, kind);

	ctx.res.nb_free_groups = fib_chunks_free_obj_count(&p->allocs[PCTRIE_K_GROUP]);
	ctx.res.nb_all_groups = p->counts[PCTRIE_K_GROUP].nb_all;

	audit_counts(&ctx, nb_all);

	if (res != NULL)
		*res = ctx.res;

out:
	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		free(ctx.seen[kind]);

	if (ret != 0)
		return ret;

	return ctx.failed ? -EINVAL : 0;
}
