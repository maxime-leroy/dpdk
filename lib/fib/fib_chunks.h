/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#ifndef _FIB_CHUNKS_H_
#define _FIB_CHUNKS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/queue.h>

#include <rte_compat.h>

/*
 * Objects of one size, cut from chunks of memory taken from the EAL heap when
 * objects are needed. A chunk keeps its own free objects. Objects are taken
 * from the lowest chunk that has free ones. A chunk whose objects are all
 * free can be given back.
 *
 * A chunk starts on a cache line: objects of a size multiple of
 * RTE_CACHE_LINE_MIN_SIZE are aligned on RTE_CACHE_LINE_MIN_SIZE.
 *
 * The caller keeps the index of the chunk of each object it takes, and
 * serializes the calls on an allocator.
 */

/* The index of no chunk. */
#define FIB_CHUNK_NONE          UINT32_MAX

/* The size of an object is rounded up to a multiple of that many bytes. */
#define FIB_CHUNK_OBJ_ALIGN     sizeof(uint64_t)

struct fib_chunks_conf {
	int socket_id;                  /* of the memory of the chunks */
	uint32_t obj_size;              /* bytes of an object */
	uint32_t objs_per_chunk;        /* objects in a chunk */
};

/* The start of every object: it chains the free objects of a chunk. */
struct fib_chunk_obj {
	SLIST_ENTRY(fib_chunk_obj) next;
};

struct fib_chunk {
	uint8_t *mem;                           /* NULL: given back to the EAL heap */
	SLIST_HEAD(, fib_chunk_obj) free;       /* free objects */
	uint32_t nb_free_objs;                  /* objects in free */
};

/*
 * The table of chunks, here with 3 chunks:
 *
 *   index     0        1         2          3       4 ... 63
 *          [chunk]  [chunk]  [given back] [chunk]   never used
 *          |<---------- chunks_end = 4 --------->|
 *          |<------------------ chunks_alloc = 64 ------------------>|
 *
 * A chunk given back leaves a hole at its index (mem is NULL), as each object
 * keeps the index of its chunk; the next chunk taken fills the lowest hole.
 * The table is made larger when chunks_end reaches chunks_alloc.
 */
struct fib_chunks {
	struct fib_chunks_conf conf;    /* obj_size is rounded up */

	/* the table of chunks, indexed by chunk index */
	struct fib_chunk *chunks;
	uint32_t nb_chunks;             /* chunks, not given back */
	uint32_t chunks_end;            /* the indexes of the chunks are below it */
	uint32_t chunks_alloc;          /* allocated entries of chunks and bits of free_map */

	/* the free objects */
	uint64_t *free_map;             /* an rte_bitset: bit i set when chunk i has free objects */
	uint32_t first_free;            /* lowest chunk with free objects, or FIB_CHUNK_NONE */
	uint32_t nb_empty_chunks;       /* chunks whose objects are all free */
	uint64_t nb_free_objs;          /* free objects of all the chunks */
};

/* The chunks taken from the EAL heap and not given back. */
static inline uint32_t
fib_chunks_count(const struct fib_chunks *a)
{
	return a->nb_chunks;
}

/* The objects in one chunk. */
static inline uint32_t
fib_chunks_objs_per_chunk(const struct fib_chunks *a)
{
	return a->conf.objs_per_chunk;
}

/* The bytes of a chunk. */
static inline size_t
fib_chunks_chunk_size(const struct fib_chunks *a)
{
	return (size_t)a->conf.objs_per_chunk * a->conf.obj_size;
}

/* The objects of the chunks, free or not. */
static inline uint64_t
fib_chunks_obj_count(const struct fib_chunks *a)
{
	return (uint64_t)a->nb_chunks * a->conf.objs_per_chunk;
}

/* The free objects. */
static inline uint64_t
fib_chunks_free_obj_count(const struct fib_chunks *a)
{
	return a->nb_free_objs;
}

/* The index chunk is the one of a chunk, not given back. */
static inline bool
fib_chunks_is_valid_chunk(const struct fib_chunks *a, uint32_t chunk)
{
	return chunk < a->chunks_end && a->chunks[chunk].mem != NULL;
}

/* obj is an object of the chunk of index chunk. */
static inline bool
fib_chunks_is_valid_obj(const struct fib_chunks *a, uint32_t chunk, const void *obj)
{
	uintptr_t o = (uintptr_t)obj;
	uintptr_t mem;

	if (!fib_chunks_is_valid_chunk(a, chunk))
		return false;

	mem = (uintptr_t)a->chunks[chunk].mem;
	return o >= mem && o - mem < fib_chunks_chunk_size(a) &&
	       (o - mem) % a->conf.obj_size == 0;
}

/*
 * Prepare an allocator of objects of conf->obj_size bytes. It takes no
 * memory yet. Returns 0, or -EINVAL for a wrong configuration.
 */
__rte_internal
int
fib_chunks_init(struct fib_chunks *a, const struct fib_chunks_conf *conf);

/* Give back the memory of all the chunks, whatever their objects. */
__rte_internal
void
fib_chunks_free(struct fib_chunks *a);

/*
 * Take a chunk from the EAL heap and cut it into free objects.
 * Returns 0, or -ENOMEM without memory.
 */
__rte_internal
int
fib_chunks_alloc_chunk(struct fib_chunks *a);

/*
 * Take a free object and the index of its chunk, or NULL if there is no free
 * object. It never takes memory from the EAL heap: fib_chunks_alloc_chunk()
 * gives more free objects.
 */
__rte_internal
struct fib_chunk_obj *
fib_chunks_get(struct fib_chunks *a, uint32_t *chunk);

/* An object taken from chunk is free again. */
__rte_internal
void
fib_chunks_put(struct fib_chunks *a, struct fib_chunk_obj *obj, uint32_t chunk);

/*
 * Give back to the EAL heap the chunks whose objects are all free, highest
 * first, while nb_spare_chunks such chunks stay and the chunks left hold at
 * least min_objs objects.
 */
__rte_internal
void
fib_chunks_shrink(struct fib_chunks *a, uint64_t min_objs, uint32_t nb_spare_chunks);

/* Check that the free objects of each chunk match the counters: 0 or -EINVAL. */
__rte_internal
int
fib_chunks_audit(const struct fib_chunks *a);

#endif /* _FIB_CHUNKS_H_ */
