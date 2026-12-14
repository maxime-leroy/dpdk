/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#include <rte_bitset.h>
#include <rte_common.h>
#include <rte_log.h>
#include <rte_malloc.h>

#include <eal_export.h>

#include "fib_chunks.h"
#include "fib_log.h"

/*
 * The table of chunks starts with room for TABLE_MIN_CHUNKS chunks, a
 * multiple of the bits of a bitset word, and grows by TABLE_GROWTH when full.
 */
#define TABLE_MIN_CHUNKS        RTE_BITSET_WORD_BITS
#define TABLE_GROWTH            2

/* The most bytes of a chunk. */
#define CHUNK_MAX_SIZE          UINT32_MAX

/* The lowest chunk with free objects at index from or above, or FIB_CHUNK_NONE. */
static uint32_t
find_free_chunk(const struct fib_chunks *a, uint32_t from)
{
	ssize_t bit;

	if (from >= a->nb_chunks)
		return FIB_CHUNK_NONE;

	bit = rte_bitset_find_set(a->free_map, a->nb_chunks, from,
				  a->nb_chunks - from);
	if (bit < 0)
		return FIB_CHUNK_NONE;

	return bit;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_put)
void
fib_chunks_put(struct fib_chunks *a, struct fib_chunk_obj *obj, uint32_t chunk)
{
	struct fib_chunk *c = &a->chunks[chunk];

	SLIST_INSERT_HEAD(&c->free, obj, next);
	c->nb_free_objs++;
	a->nb_free_objs++;

	if (c->nb_free_objs == 1)
		rte_bitset_set(a->free_map, chunk);
	if (chunk < a->first_free)
		a->first_free = chunk;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_init)
int
fib_chunks_init(struct fib_chunks *a, const struct fib_chunks_conf *conf)
{
	uint32_t obj_size;

	if (conf->obj_size == 0 || conf->objs_per_chunk == 0)
		return -EINVAL;

	obj_size = RTE_MAX(conf->obj_size, (uint32_t)sizeof(struct fib_chunk_obj));
	obj_size = RTE_ALIGN_CEIL(obj_size, FIB_CHUNK_OBJ_ALIGN);
	if (obj_size < conf->obj_size ||
	    (uint64_t)obj_size * conf->objs_per_chunk > CHUNK_MAX_SIZE)
		return -EINVAL;

	memset(a, 0, sizeof(*a));
	a->conf = *conf;
	a->conf.obj_size = obj_size;
	a->first_free = FIB_CHUNK_NONE;

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_free)
void
fib_chunks_free(struct fib_chunks *a)
{
	uint32_t i;

	for (i = 0; i < a->nb_chunks; i++)
		rte_free(a->chunks[i].mem);

	rte_free(a->chunks);
	rte_free(a->free_map);
}

/* Make room for more chunks in the table of chunks and in free_map. */
static int
table_grow(struct fib_chunks *a)
{
	uint64_t alloc = RTE_MAX(TABLE_MIN_CHUNKS, (uint64_t)TABLE_GROWTH * a->chunks_alloc);
	struct fib_chunk *chunks;
	uint64_t *map;

	/* the chunk indexes stay below FIB_CHUNK_NONE */
	if (alloc >= FIB_CHUNK_NONE || alloc > SIZE_MAX / sizeof(*chunks))
		return -ENOMEM;

	chunks = rte_realloc_socket(a->chunks, alloc * sizeof(*chunks), 0,
				    a->conf.socket_id);
	if (chunks == NULL)
		return -ENOMEM;
	a->chunks = chunks;

	map = rte_realloc_socket(a->free_map, RTE_BITSET_SIZE(alloc), 0,
				 a->conf.socket_id);
	if (map == NULL)
		return -ENOMEM;
	memset(map + RTE_BITSET_NUM_WORDS(a->chunks_alloc), 0,
	       RTE_BITSET_SIZE(alloc) - RTE_BITSET_SIZE(a->chunks_alloc));
	a->free_map = map;

	a->chunks_alloc = alloc;

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_alloc_chunk)
int
fib_chunks_alloc_chunk(struct fib_chunks *a)
{
	uint32_t chunk = a->nb_chunks;
	uint8_t *mem;
	uint32_t i;
	int ret;

	if (chunk == a->chunks_alloc) {
		ret = table_grow(a);
		if (ret != 0)
			return ret;
	}

	mem = rte_malloc_socket(NULL, fib_chunks_chunk_size(a),
				RTE_CACHE_LINE_SIZE, a->conf.socket_id);
	if (mem == NULL)
		return -ENOMEM;

	a->chunks[chunk] = (struct fib_chunk){ .mem = mem };
	a->nb_chunks++;

	/* cut the chunk into objects, all free */
	for (i = 0; i < a->conf.objs_per_chunk; i++)
		fib_chunks_put(a, RTE_PTR_ADD(mem, (size_t)i * a->conf.obj_size), chunk);

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_get)
struct fib_chunk_obj *
fib_chunks_get(struct fib_chunks *a, uint32_t *chunk)
{
	struct fib_chunk_obj *o;
	struct fib_chunk *c;

	if (a->first_free == FIB_CHUNK_NONE)
		return NULL;

	*chunk = a->first_free;
	c = &a->chunks[*chunk];

	o = SLIST_FIRST(&c->free);
	SLIST_REMOVE_HEAD(&c->free, next);
	c->nb_free_objs--;
	a->nb_free_objs--;

	if (c->nb_free_objs == 0) {
		rte_bitset_clear(a->free_map, *chunk);
		a->first_free = a->nb_free_objs == 0 ? FIB_CHUNK_NONE :
				find_free_chunk(a, *chunk + 1);
	}

	return o;
}

/* The free objects of the chunk of index chunk, or -1 if one is not in it. */
static int64_t
count_free_objs(const struct fib_chunks *a, uint32_t chunk)
{
	const struct fib_chunk_obj *o;
	uint32_t n = 0;

	SLIST_FOREACH(o, &a->chunks[chunk].free, next) {
		if (n == a->conf.objs_per_chunk ||
		    !fib_chunks_is_valid_obj(a, chunk, o))
			return -1;
		n++;
	}

	return n;
}

/* The index chunk is the one of a chunk that has free objects. */
static bool
chunk_has_free_objs(const struct fib_chunks *a, uint32_t chunk)
{
	if (!fib_chunks_is_valid_chunk(a, chunk))
		return false;

	return a->chunks[chunk].nb_free_objs != 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_audit)
int
fib_chunks_audit(const struct fib_chunks *a)
{
	uint32_t first_free = FIB_CHUNK_NONE;
	uint64_t nb_free_objs = 0;
	int ret = 0;
	uint32_t i;

	/* count again the chunks and their free objects, from their free lists */
	for (i = 0; i < a->nb_chunks; i++) {
		const struct fib_chunk *c = &a->chunks[i];
		int64_t n;

		n = count_free_objs(a, i);
		if (n != c->nb_free_objs) {
			FIB_LOG(ERR, "chunk %u: %" PRId64 " free objects in its list, "
				"its counter says %u", i, n, c->nb_free_objs);
			ret = -EINVAL;
			continue;
		}

		nb_free_objs += n;
		if (n != 0 && first_free == FIB_CHUNK_NONE)
			first_free = i;
	}

	/* the bit of each index of the table says if its chunk has free objects */
	for (i = 0; i < a->chunks_alloc; i++) {
		if (rte_bitset_test(a->free_map, i) != chunk_has_free_objs(a, i)) {
			FIB_LOG(ERR, "chunk %u: wrong bit in free_map", i);
			ret = -EINVAL;
		}
	}

	/* the counters match what was counted again */
	if (nb_free_objs != a->nb_free_objs || first_free != a->first_free) {
		FIB_LOG(ERR, "counted again %" PRIu64 " free objects, first free %u; "
			"the counters say %" PRIu64 ", %u", nb_free_objs, first_free,
			a->nb_free_objs, a->first_free);
		ret = -EINVAL;
	}

	return ret;
}
