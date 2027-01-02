/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#define ALLOW_INTERNAL_API

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "fib_chunks.h"
#include "test.h"

#define SMALL           64      /* bytes of a small object */
#define BIG             4096    /* bytes of an object that fills its chunk */
#define OBJS            100     /* objects in a chunk */
#define NB_CHUNKS       200     /* more than the bits of a word of the bitset */
#define NEAR_CHUNK      10      /* a chunk in the first word of the bitset */
#define FAR_CHUNK       100     /* a chunk in the second word of the bitset */
#define NB_GIVEN        10      /* chunks given back by a shrink with a minimum */

/* Check the chunks taken from the system and the free objects among theirs. */
static int
expect(const struct fib_chunks *a, uint32_t chunks, uint64_t free)
{
	TEST_ASSERT_EQUAL(fib_chunks_count(a), chunks, "%u chunks, not %u",
			  fib_chunks_count(a), chunks);
	TEST_ASSERT_EQUAL(fib_chunks_free_obj_count(a), free,
			  "%" PRIu64 " free objects, not %" PRIu64,
			  fib_chunks_free_obj_count(a), free);
	TEST_ASSERT_EQUAL(fib_chunks_obj_count(a),
			  (uint64_t)chunks * fib_chunks_objs_per_chunk(a),
			  "%" PRIu64 " objects in %u chunks", fib_chunks_obj_count(a), chunks);
	TEST_ASSERT_SUCCESS(fib_chunks_audit(a), "audit failed");
	return TEST_SUCCESS;
}

static int
test_init(void)
{
	struct fib_chunks_conf conf = { .obj_size = 1, .objs_per_chunk = OBJS };
	struct fib_chunks a;
	uint32_t chunk;

	conf.obj_size = 0;
	TEST_ASSERT_EQUAL(fib_chunks_init(&a, &conf), -EINVAL, "no object size");
	conf.obj_size = 1;
	conf.objs_per_chunk = 0;
	TEST_ASSERT_EQUAL(fib_chunks_init(&a, &conf), -EINVAL, "no object a chunk");
	/* a chunk of 4 GB, one byte above the largest */
	conf.obj_size = 1 << 20;
	conf.objs_per_chunk = 1 << 12;
	TEST_ASSERT_EQUAL(fib_chunks_init(&a, &conf), -EINVAL, "chunk too large");

	/* objects are rounded up to 8 bytes, and hold the free link */
	conf.obj_size = 1;
	conf.objs_per_chunk = OBJS;
	TEST_ASSERT_SUCCESS(fib_chunks_init(&a, &conf), "init failed");
	TEST_ASSERT_EQUAL(fib_chunks_objs_per_chunk(&a), OBJS, "%u objects a chunk",
			  fib_chunks_objs_per_chunk(&a));
	TEST_ASSERT_EQUAL(fib_chunks_chunk_size(&a), FIB_CHUNK_OBJ_ALIGN * OBJS,
			  "%zu bytes a chunk", fib_chunks_chunk_size(&a));
	TEST_ASSERT_SUCCESS(expect(&a, 0, 0), "memory taken before any object");
	TEST_ASSERT_NULL(fib_chunks_get(&a, &chunk), "object taken without a chunk");
	fib_chunks_free(&a);
	return TEST_SUCCESS;
}

/* Objects come from the lowest chunk with free ones, inside their chunk. */
static int
test_take_put(void)
{
	struct fib_chunks_conf conf = { .obj_size = SMALL, .objs_per_chunk = OBJS };
	struct fib_chunk_obj *first = NULL;
	struct fib_chunk_obj *o;
	struct fib_chunks a;
	uint32_t chunk, i;

	TEST_ASSERT_SUCCESS(fib_chunks_init(&a, &conf), "init failed");
	TEST_ASSERT_SUCCESS(fib_chunks_alloc_chunk(&a), "no chunk");
	TEST_ASSERT_SUCCESS(expect(&a, 1, OBJS), "one chunk cut");
	for (i = 0; i < OBJS; i++) {
		o = fib_chunks_get(&a, &chunk);
		TEST_ASSERT(o != NULL && chunk == 0, "object %u not from chunk 0", i);
		TEST_ASSERT(fib_chunks_is_valid_obj(&a, 0, o), "object %u out of its chunk", i);
		if (i == 0)
			first = o;
	}
	TEST_ASSERT(!fib_chunks_is_valid_obj(&a, 0, RTE_PTR_ADD(first, 1)) &&
		    !fib_chunks_is_valid_obj(&a, 0, RTE_PTR_ADD(first, SMALL * OBJS)) &&
		    !fib_chunks_is_valid_obj(&a, 1, first), "object of no chunk accepted");
	TEST_ASSERT_NULL(fib_chunks_get(&a, &chunk), "more objects than cut");
	TEST_ASSERT_SUCCESS(expect(&a, 1, 0), "chunk full");

	TEST_ASSERT_SUCCESS(fib_chunks_alloc_chunk(&a), "no chunk");
	o = fib_chunks_get(&a, &chunk);
	TEST_ASSERT(o != NULL && chunk == 1, "object not from the new chunk");
	/* an object put back in the lowest chunk is the next one taken */
	fib_chunks_put(&a, first, 0);
	TEST_ASSERT_SUCCESS(expect(&a, 2, OBJS), "one object put back");
	TEST_ASSERT(fib_chunks_get(&a, &chunk) == first && chunk == 0,
		    "object not taken from the lowest chunk");
	fib_chunks_put(&a, first, 0);
	fib_chunks_put(&a, o, 1);
	TEST_ASSERT_SUCCESS(expect(&a, 2, OBJS + 1), "objects put back");
	fib_chunks_free(&a);
	return TEST_SUCCESS;
}

/*
 * More chunks than one word of the bitset holds: the objects still come from
 * the lowest chunk with free ones, the highest empty chunks are given back
 * first, and a chunk given back leaves an entry that the next chunk takes.
 */
static int
test_shrink(void)
{
	struct fib_chunks_conf conf = { .obj_size = BIG, .objs_per_chunk = 1 };
	const uint32_t n = NB_CHUNKS;
	struct fib_chunks a;
	void *o[NB_CHUNKS];
	uint32_t chunk, i;

	TEST_ASSERT_SUCCESS(fib_chunks_init(&a, &conf), "init failed");
	for (i = 0; i < n; i++) {
		TEST_ASSERT_SUCCESS(fib_chunks_alloc_chunk(&a), "no chunk %u", i);
		o[i] = fib_chunks_get(&a, &chunk);
		TEST_ASSERT(o[i] != NULL && chunk == i, "object %u from chunk %u",
			    i, chunk);
	}
	TEST_ASSERT_SUCCESS(expect(&a, n, 0), "all taken");

	/* the next chunk with a free object is found words of the bitset away */
	fib_chunks_put(&a, o[FAR_CHUNK], FAR_CHUNK);
	fib_chunks_put(&a, o[NEAR_CHUNK], NEAR_CHUNK);
	TEST_ASSERT(fib_chunks_get(&a, &chunk) == o[NEAR_CHUNK] && chunk == NEAR_CHUNK,
		    "object not taken from chunk %u", NEAR_CHUNK);
	TEST_ASSERT(fib_chunks_get(&a, &chunk) == o[FAR_CHUNK] && chunk == FAR_CHUNK,
		    "object not taken from chunk %u", FAR_CHUNK);

	/* free the chunks of odd index from the top: the lowest is taken first */
	for (i = n; i-- > 0;)
		if (i % 2 == 1)
			fib_chunks_put(&a, o[i], i);
	TEST_ASSERT_SUCCESS(expect(&a, n, n / 2), "half free");
	TEST_ASSERT(fib_chunks_get(&a, &chunk) == o[1] && chunk == 1,
		    "object not taken from the lowest chunk");
	fib_chunks_put(&a, o[1], 1);

	/* nothing is given back when fewer objects than asked would stay */
	TEST_ASSERT_EQUAL(a.nb_empty_chunks, n / 2, "%u empty chunks",
			  a.nb_empty_chunks);
	fib_chunks_shrink(&a, n, 1);
	TEST_ASSERT_SUCCESS(expect(&a, n, n / 2), "chunks given back below the minimum");

	/* the highest empty chunks go first, down to the minimum */
	fib_chunks_shrink(&a, n - NB_GIVEN, 1);
	TEST_ASSERT_SUCCESS(expect(&a, n - NB_GIVEN, n / 2 - NB_GIVEN),
			    "%u chunks not given back", NB_GIVEN);
	/* the empty chunks have the odd indexes */
	TEST_ASSERT(!fib_chunks_is_valid_chunk(&a, n - 1) &&
		    !fib_chunks_is_valid_chunk(&a, n - 2 * NB_GIVEN + 1) &&
		    fib_chunks_is_valid_chunk(&a, n - 2 * NB_GIVEN - 1),
		    "not the highest chunks given back");

	/* without a minimum, the spare empty chunk stays: the lowest */
	fib_chunks_shrink(&a, 0, 1);
	TEST_ASSERT_SUCCESS(expect(&a, n / 2 + 1, 1), "one empty chunk kept");
	TEST_ASSERT_EQUAL(a.nb_empty_chunks, 1, "%u empty chunks",
			  a.nb_empty_chunks);
	TEST_ASSERT(fib_chunks_is_valid_chunk(&a, 0) && fib_chunks_is_valid_chunk(&a, 1) &&
		    !fib_chunks_is_valid_chunk(&a, 3) && !fib_chunks_is_valid_chunk(&a, n),
		    "chunks given back still there");
	TEST_ASSERT_EQUAL(a.chunks_end, n - 1, "entries after the last chunk");

	/* the next chunk takes the lowest index given back, the second odd one */
	TEST_ASSERT_SUCCESS(fib_chunks_alloc_chunk(&a), "no chunk");
	TEST_ASSERT(fib_chunks_is_valid_chunk(&a, 3), "new chunk not at index 3");
	TEST_ASSERT_SUCCESS(expect(&a, n / 2 + 2, 2), "one more chunk");

	for (i = 0; i < n; i += 2)
		fib_chunks_put(&a, o[i], i);
	TEST_ASSERT_SUCCESS(expect(&a, n / 2 + 2, n / 2 + 2), "all free");

	/* without a spare chunk, every empty chunk is given back */
	fib_chunks_shrink(&a, 0, 0);
	TEST_ASSERT_SUCCESS(expect(&a, 0, 0), "empty chunks kept");
	TEST_ASSERT_EQUAL(a.chunks_end, 0, "entries after the last chunk");
	fib_chunks_free(&a);
	return TEST_SUCCESS;
}

/* The audit finds a counter that does not match the chunks. */
static int
test_audit(void)
{
	struct fib_chunks_conf conf = { .obj_size = SMALL, .objs_per_chunk = OBJS };
	struct fib_chunks a;

	TEST_ASSERT_SUCCESS(fib_chunks_init(&a, &conf), "init failed");
	TEST_ASSERT_SUCCESS(fib_chunks_alloc_chunk(&a), "no chunk");
	TEST_ASSERT_SUCCESS(fib_chunks_audit(&a), "audit failed");
	a.nb_free_objs--;
	TEST_ASSERT_EQUAL(fib_chunks_audit(&a), -EINVAL, "wrong count not found");
	a.nb_free_objs++;
	a.chunks[0].nb_free_objs--;
	TEST_ASSERT_EQUAL(fib_chunks_audit(&a), -EINVAL, "wrong count not found");
	a.chunks[0].nb_free_objs++;
	TEST_ASSERT_SUCCESS(fib_chunks_audit(&a), "audit failed");
	fib_chunks_free(&a);
	return TEST_SUCCESS;
}

static struct unit_test_suite fib_chunks_tests = {
	.suite_name = "fib chunks autotest",
	.unit_test_cases = {
		TEST_CASE(test_init),
		TEST_CASE(test_take_put),
		TEST_CASE(test_shrink),
		TEST_CASE(test_audit),
		TEST_CASES_END()
	}
};

static int
test_fib_chunks(void)
{
	return unit_test_suite_runner(&fib_chunks_tests);
}

REGISTER_FAST_TEST(fib_chunks_autotest, NOHUGE_OK, ASAN_OK, test_fib_chunks);
