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

	if (from >= a->chunks_end)
		return FIB_CHUNK_NONE;

	bit = rte_bitset_find_set(a->free_map, a->chunks_end, from,
				  a->chunks_end - from);
	if (bit < 0)
		return FIB_CHUNK_NONE;

	return bit;
}

/* The index chunk is the one of a chunk whose objects are all free. */
static bool
chunk_is_empty(const struct fib_chunks *a, uint32_t chunk)
{
	const struct fib_chunk *c = &a->chunks[chunk];

	return c->mem != NULL && c->nb_free_objs == a->conf.objs_per_chunk;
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
	if (chunk_is_empty(a, chunk))
		a->nb_empty_chunks++;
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

	for (i = 0; i < a->chunks_end; i++)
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

/* The index for a new chunk: the one of a chunk given back, or the next one. */
static uint32_t
find_unused_index(const struct fib_chunks *a)
{
	uint32_t chunk;

	if (a->nb_chunks == a->chunks_end)
		return a->chunks_end;

	for (chunk = 0; chunk < a->chunks_end; chunk++)
		if (a->chunks[chunk].mem == NULL)
			break;

	return chunk;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_alloc_chunk)
int
fib_chunks_alloc_chunk(struct fib_chunks *a)
{
	uint32_t chunk = find_unused_index(a);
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
	if (chunk == a->chunks_end)
		a->chunks_end++;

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
	if (chunk_is_empty(a, *chunk))
		a->nb_empty_chunks--;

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

/* Give a chunk whose objects are all free back to the EAL heap. */
static void
free_chunk(struct fib_chunks *a, uint32_t chunk)
{
	struct fib_chunk *c = &a->chunks[chunk];

	a->nb_free_objs -= c->nb_free_objs;
	a->nb_empty_chunks--;
	a->nb_chunks--;
	rte_bitset_clear(a->free_map, chunk);

	rte_free(c->mem);
	*c = (struct fib_chunk){ .mem = NULL };

	if (a->first_free == chunk)
		a->first_free = find_free_chunk(a, chunk + 1);

	while (a->chunks_end > 0 && a->chunks[a->chunks_end - 1].mem == NULL)
		a->chunks_end--;
}

/* A chunk can be given back: nb_spare_chunks empty ones stay, and min_objs objects. */
static bool
can_shrink(const struct fib_chunks *a, uint64_t min_objs, uint32_t nb_spare_chunks)
{
	if (a->nb_empty_chunks <= nb_spare_chunks)
		return false;

	/* at least one chunk here: the subtraction cannot wrap */
	return fib_chunks_obj_count(a) - a->conf.objs_per_chunk >= min_objs;
}

RTE_EXPORT_INTERNAL_SYMBOL(fib_chunks_shrink)
void
fib_chunks_shrink(struct fib_chunks *a, uint64_t min_objs, uint32_t nb_spare_chunks)
{
	uint32_t chunk = a->chunks_end;

	/* the chunks are only walked when one of them can be given back */
	while (chunk > 0 && can_shrink(a, min_objs, nb_spare_chunks)) {
		chunk--;
		if (chunk_is_empty(a, chunk))
			free_chunk(a, chunk);
	}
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
	uint32_t first_free = FIB_CHUNK_NONE, nb_empty_chunks = 0, nb_chunks = 0;
	uint64_t nb_free_objs = 0;
	int ret = 0;
	uint32_t i;

	/* count again the chunks and their free objects, from their free lists */
	for (i = 0; i < a->chunks_end; i++) {
		const struct fib_chunk *c = &a->chunks[i];
		int64_t n;

		if (c->mem == NULL)
			continue;

		n = count_free_objs(a, i);
		if (n != c->nb_free_objs) {
			FIB_LOG(ERR, "chunk %u: %" PRId64 " free objects in its list, "
				"its counter says %u", i, n, c->nb_free_objs);
			ret = -EINVAL;
			continue;
		}

		nb_chunks++;
		nb_free_objs += n;
		if (n == a->conf.objs_per_chunk)
			nb_empty_chunks++;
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

	/* the last index in use is the one of a chunk */
	if (a->chunks_end != 0 && a->chunks[a->chunks_end - 1].mem == NULL) {
		FIB_LOG(ERR, "chunk indexes left after the last chunk");
		ret = -EINVAL;
	}

	/* the counters match what was counted again */
	if (nb_chunks != a->nb_chunks || nb_free_objs != a->nb_free_objs ||
	    nb_empty_chunks != a->nb_empty_chunks || first_free != a->first_free) {
		FIB_LOG(ERR, "counted again %u chunks, %" PRIu64 " free objects, "
			"%u empty chunks, first free %u; the counters say %u, %"
			PRIu64 ", %u, %u", nb_chunks, nb_free_objs, nb_empty_chunks,
			first_free, a->nb_chunks, a->nb_free_objs,
			a->nb_empty_chunks, a->first_free);
		ret = -EINVAL;
	}

	return ret;
}
