/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <rte_common.h>

#include <rte_fib_pctrie.h>

#include "pctrie.h"

/* An empty pool, in the memory of that socket. */
int
pctrie_pool_init(struct pctrie_pool *p, int socket_id)
{
	const struct fib_chunks_conf chunks_conf[PCTRIE_NB_KINDS] = {
		[PCTRIE_K_GROUP] = {
			.socket_id = socket_id,
			.obj_size = sizeof(struct pctrie_group),
			.objs_per_chunk = PCTRIE_GROUPS_PER_CHUNK,
		},
	};
	unsigned int kind;
	int ret;

	/* the chunk allocator gives objects by their link: a node starts with it */
	RTE_BUILD_BUG_ON(offsetof(struct pctrie_node, free) != 0);
	RTE_BUILD_BUG_ON(~PCTRIE_PTR_MASK >= alignof(struct pctrie_group));
	RTE_BUILD_BUG_ON(RTE_FIB_PCTRIE_MIN_SIZE * PCTRIE_BYTES_PER_KB <
			 PCTRIE_GROUPS_PER_CHUNK * sizeof(struct pctrie_group));

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++) {
		ret = fib_chunks_init(&p->allocs[kind], &chunks_conf[kind]);
		if (ret != 0)
			return ret;
	}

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
