/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <rte_bitset.h>
#include <rte_common.h>

#include "fib_log.h"
#include "pctrie.h"

/* Walk of a whole table, for the unit tests. */

/* The nodes of that kind in the table: those neither free nor waiting. */
static uint64_t
pool_used_count(const struct pctrie_pool *p, unsigned int kind)
{
	return fib_chunks_obj_count(&p->allocs[kind]) -
	       fib_chunks_free_obj_count(&p->allocs[kind]) - p->counts[kind].nb_waiting;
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
#define DIGEST_LEN_SHIFT        8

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
	CHECK(ctx, audit_chunk(ctx, g, PCTRIE_K_GROUP),
	      "group at depth %u not in a chunk of groups", depth);
	CHECK(ctx, depth + PCTRIE_LEVEL_BITS <= key_bits, "group at depth %u", depth);
	CHECK(ctx, PCTRIE_BYTE(e) == 0,
	      "group at depth %u with byte %u in its entry", depth, PCTRIE_BYTE(e));
	if (ctx->failed)
		return;

	CHECK(ctx, audit_once(ctx, g, PCTRIE_K_GROUP), "group at depth %u reached twice", depth);

	/* with fewer than two branches, a delete should have compacted it */
	for (i = 0; i < RTE_DIM(g->slots); i++) {
		if (pctrie_slot_is_branch(pctrie_load(&g->slots[i]), depth))
			nb_branches++;
	}

	CHECK(ctx, nb_branches >= 2,
	      "group at depth %u with %u branch: should be %s",
	      depth, nb_branches, nb_branches == 0 ? "a leaf" : "a skip");

	audit_slots(ctx, g->slots, RTE_DIM(g->slots), depth + PCTRIE_LEVEL_BITS);
}

/* The skip of the entry e of a slot at a depth, then the entry below it. */
static void
audit_skip(struct audit_ctx *ctx, uint64_t e, unsigned int depth)
{
	unsigned int key_bits = PCTRIE_LEVEL_BITS * ctx->t->key_len;
	const struct pctrie_skip *s = PCTRIE_PTR(e);
	unsigned int end = depth + PCTRIE_LEVEL_BITS * s->hdr.nb_bytes;
	uint8_t pattern[PCTRIE_KEY_MAX], mask[PCTRIE_KEY_MAX];
	unsigned int kind = pctrie_node_kind(s);
	bool wide = kind == PCTRIE_K_WIDE_SKIP;
	uint64_t miss[PCTRIE_KEY_MAX - 1];
	unsigned int i;
	uint64_t next;

	ctx->res.nb_skips++;
	if (wide)
		ctx->res.nb_wide_skips++;

	audit_mix(ctx, PCTRIE_T_SKIP | (uint64_t)s->hdr.nb_bytes << DIGEST_LEN_SHIFT);

	/* the entry and the start of the node, before the rest of it is read */
	CHECK(ctx, (kind == PCTRIE_K_SKIP || wide) && audit_chunk(ctx, s, kind),
	      "skip at depth %u not in a chunk of skips", depth);
	CHECK(ctx, s->hdr.nb_bytes >= 1 && end <= key_bits,
	      "skip of %u bytes at depth %u", s->hdr.nb_bytes, depth);
	CHECK(ctx, s->hdr.start == depth / PCTRIE_LEVEL_BITS,
	      "skip at depth %u that starts at byte %u", depth, s->hdr.start);
	CHECK(ctx, PCTRIE_BYTE(e) == ((end / PCTRIE_LEVEL_BITS) & PCTRIE_BYTE_MASK),
	      "skip at depth %u with byte %u in its entry", depth, PCTRIE_BYTE(e));
	CHECK(ctx, (PCTRIE_TAG(e) == PCTRIE_T_WIDE_SKIP) == wide,
	      "skip at depth %u with tag %u in its entry", depth, (unsigned int)PCTRIE_TAG(e));
	if (ctx->failed)
		return;

	CHECK(ctx, audit_once(ctx, s, kind), "skip at depth %u reached twice", depth);

	/* the pattern and the mask, byte by byte: set on the bytes of the skip only */
	memcpy(pattern, s->pattern, sizeof(pattern));
	memcpy(mask, s->mask, sizeof(mask));
	for (i = 0; i < PCTRIE_KEY_MAX; i++) {
		bool in_skip = i >= depth / PCTRIE_LEVEL_BITS &&
			       i < end / PCTRIE_LEVEL_BITS;

		CHECK(ctx, mask[i] == (in_skip ? UINT8_MAX : 0),
		      "skip at depth %u: bad mask at byte %u", depth, i);
		CHECK(ctx, in_skip || pattern[i] == 0,
		      "skip at depth %u: pattern set at byte %u, out of the skip", depth, i);
		if (in_skip)
			audit_mix(ctx, pattern[i]);
	}

	/* the miss leaves: the leaf of the longest route ending before each byte */
	pctrie_skip_miss_read(s, 0, s->hdr.nb_bytes, miss);
	for (i = 0; i < s->hdr.nb_bytes; i++) {
		int byte_depth = depth + PCTRIE_LEVEL_BITS * i;

		CHECK(ctx, PCTRIE_TAG(miss[i]) == PCTRIE_T_LEAF,
		      "skip at depth %u: miss entry of byte %u is not a leaf", depth, i);
		if (ctx->failed)
			return;

		CHECK(ctx, PCTRIE_LEAF_LEN(miss[i]) <= byte_depth,
		      "skip at depth %u: miss leaf of byte %u of a /%d route", depth, i,
		      PCTRIE_LEAF_LEN(miss[i]));
		CHECK(ctx, i == 0 || miss[i] == miss[i - 1] ||
		      PCTRIE_LEAF_LEN(miss[i]) == byte_depth,
		      "skip at depth %u: miss leaf of byte %u changes with no route ending there",
		      depth, i);
		audit_mix(ctx, miss[i]);
	}

	CHECK(ctx, kind == pctrie_skip_kind(miss, s->hdr.nb_bytes),
	      "skip at depth %u: %s", depth,
	      wide ? "wide with one miss leaf" : "not wide with several miss leaves");

	/* the entry below: where the last route of the skip ends, and no other skip */
	next = pctrie_load(&s->next);
	CHECK(ctx, PCTRIE_TAG(next) != PCTRIE_T_LEAF || PCTRIE_LEAF_LEN(next) == (int)end,
	      "skip at depth %u ends after its last route, a /%d", depth,
	      PCTRIE_LEAF_LEN(next));
	CHECK(ctx, !PCTRIE_IS_SKIP(next),
	      "skip at depth %u not merged with the next one", depth);

	audit_slot(ctx, next, end);
}

/* The node of the entry e of a slot at a depth, then what is below it. */
static void
audit_slot(struct audit_ctx *ctx, uint64_t e, unsigned int depth)
{
	if (ctx->failed)
		return;

	if (PCTRIE_TAG(e) == PCTRIE_T_LEAF)
		audit_leaf(ctx, e, depth);
	else if (PCTRIE_TAG(e) == PCTRIE_T_GROUP)
		audit_group(ctx, e, depth);
	else
		audit_skip(ctx, e, depth);
}

/*
 * The nodes found by the walk against the counters of the pool, and those
 * counters against the counts made again from the RIB, nb_all and
 * nb_inner_ends.
 */
static void
audit_counts(struct audit_ctx *ctx, const int64_t nb_all[PCTRIE_NB_KINDS],
	     uint64_t nb_inner_ends)
{
	const struct pctrie_pool *p = &ctx->t->pool;
	const uint64_t nb_all_groups = p->counts[PCTRIE_K_GROUP].nb_all;
	const uint64_t nb_all_skips = p->counts[PCTRIE_K_SKIP].nb_all;
	const struct pctrie_audit *res = &ctx->res;
	/* the nodes of each kind found in the table */
	const uint64_t nb_found[PCTRIE_NB_KINDS] = {
		[PCTRIE_K_GROUP] = res->nb_groups,
		[PCTRIE_K_SKIP] = res->nb_skips - res->nb_wide_skips,
		[PCTRIE_K_WIDE_SKIP] = res->nb_wide_skips,
	};
	/* the nodes of each kind the pool owns at least, for all the routes */
	const uint64_t nb_needed[PCTRIE_NB_KINDS] = {
		[PCTRIE_K_GROUP] = nb_all_groups,
		[PCTRIE_K_SKIP] = nb_all_groups + nb_all_skips,
		[PCTRIE_K_WIDE_SKIP] = p->nb_inner_ends,
	};
	uint64_t nb_waiting = 0;
	unsigned int kind;

	/* the counters of all the routes match the RIB */
	CHECK(ctx, nb_all[PCTRIE_K_GROUP] == (int64_t)nb_all_groups &&
	      nb_all[PCTRIE_K_SKIP] == (int64_t)nb_all_skips,
	      "%" PRId64 " groups and %" PRId64 " skips for all the routes of the RIB, "
	      "%" PRIu64 " and %" PRIu64 " counted", nb_all[PCTRIE_K_GROUP],
	      nb_all[PCTRIE_K_SKIP], nb_all_groups, nb_all_skips);
	CHECK(ctx, nb_inner_ends == p->nb_inner_ends,
	      "%" PRIu64 " routes can end inside a skip, %" PRIu64 " counted",
	      nb_inner_ends, p->nb_inner_ends);
	CHECK(ctx, res->nb_wide_skips <= p->nb_inner_ends,
	      "%" PRIu64 " wide skips for %" PRIu64 " routes that can end inside a skip",
	      res->nb_wide_skips, p->nb_inner_ends);

	/* the routes shown are a subset of all of them, or all of them */
	if (ctx->t->hide)
		CHECK(ctx, res->nb_groups <= nb_all_groups &&
		      res->nb_skips <= nb_all_groups + nb_all_skips,
		      "%" PRIu64 " groups and %" PRIu64 " skips in the table, more "
		      "than with all the routes (%" PRIu64 " and %" PRIu64 ")",
		      res->nb_groups, res->nb_skips, nb_all_groups, nb_all_skips);
	else
		CHECK(ctx, res->nb_groups == nb_all_groups && res->nb_skips == nb_all_skips,
		      "%" PRIu64 " groups and %" PRIu64 " skips in the table, %"
		      PRIu64 " and %" PRIu64 " counted",
		      res->nb_groups, res->nb_skips, nb_all_groups, nb_all_skips);

	/* of each kind: the nodes found are those in use, and enough are owned */
	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++) {
		CHECK(ctx, nb_found[kind] == pool_used_count(p, kind),
		      "%" PRIu64 " nodes of kind %u in the table, %" PRIu64
		      " counted by the pool", nb_found[kind], kind, pool_used_count(p, kind));
		CHECK(ctx, fib_chunks_obj_count(&p->allocs[kind]) >= nb_needed[kind],
		      "%" PRIu64 " nodes of kind %u owned, %" PRIu64
		      " needed for all the routes: updates may fail",
		      fib_chunks_obj_count(&p->allocs[kind]), kind, nb_needed[kind]);
		nb_waiting += p->counts[kind].nb_waiting;
	}

	CHECK(ctx, res->nb_waiting == nb_waiting,
	      "%" PRIu64 " nodes waiting, %" PRIu64 " counted by the pool",
	      res->nb_waiting, nb_waiting);
}

int
pctrie_table_audit(const struct pctrie_tbl *t, const int64_t nb_all[PCTRIE_NB_KINDS],
		   uint64_t nb_inner_ends, struct pctrie_audit *res)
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

	ctx.res.nb_waiting = rte_rcu_qsbr_list_count(&p->wait);
	ctx.res.nb_free_groups = fib_chunks_free_obj_count(&p->allocs[PCTRIE_K_GROUP]);
	ctx.res.nb_free_skips = fib_chunks_free_obj_count(&p->allocs[PCTRIE_K_SKIP]);
	ctx.res.nb_free_wide_skips = fib_chunks_free_obj_count(&p->allocs[PCTRIE_K_WIDE_SKIP]);
	ctx.res.nb_all_groups = p->counts[PCTRIE_K_GROUP].nb_all;
	ctx.res.nb_all_skips = p->counts[PCTRIE_K_SKIP].nb_all;
	ctx.res.nb_inner_ends = p->nb_inner_ends;

	audit_counts(&ctx, nb_all, nb_inner_ends);

	if (res != NULL)
		*res = ctx.res;

out:
	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		free(ctx.seen[kind]);

	if (ret != 0)
		return ret;

	return ctx.failed ? -EINVAL : 0;
}
