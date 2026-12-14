/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_common.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include <rte_fib_pctrie.h>

#include "pctrie.h"

struct pctrie_tbl *
pctrie_create(const char *name, int socket_id,
	      const struct rte_fib_pctrie_conf *conf, uint8_t key_len,
	      uint64_t def_nh)
{
	/* in bytes, as much as a size_t holds */
	uint64_t max_size = RTE_MIN((uint64_t)conf->max_size * PCTRIE_BYTES_PER_KB, SIZE_MAX);
	uint8_t root_bits = PCTRIE_DEFAULT_ROOT_BITS;
	struct pctrie_tbl *t;
	uint32_t i;

	if (conf->root_bits != 0)
		root_bits = conf->root_bits;

	if ((conf->max_size != 0 && conf->max_size < RTE_FIB_PCTRIE_MIN_SIZE) ||
	    root_bits % PCTRIE_LEVEL_BITS != 0 ||
	    root_bits > PCTRIE_ROOT_BITS_MAX ||
	    (conf->flags & ~RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION) != 0 ||
	    conf->reserved[0] != 0 || conf->reserved[1] != 0 ||
	    def_nh > PCTRIE_MAX_NH) {
		rte_errno = EINVAL;
		return NULL;
	}

	t = rte_malloc_socket(name, sizeof(*t) + (sizeof(*t->root) << root_bits),
			      RTE_CACHE_LINE_SIZE, socket_id);
	if (t == NULL) {
		rte_errno = ENOMEM;
		return NULL;
	}

	/* the loop below writes every entry of the root */
	memset(t, 0, sizeof(*t));

	if (pctrie_pool_init(&t->pool, socket_id, max_size) != 0) {
		rte_free(t);
		rte_errno = EINVAL;
		return NULL;
	}

	t->root_bits = root_bits;
	t->root_shift = PCTRIE_ROOT_WORD_BITS - root_bits;
	t->root_bytes = root_bits / PCTRIE_LEVEL_BITS;
	t->key_len = key_len;
	t->def_nh = def_nh;
	t->hide = (conf->flags & RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION) == 0;
	for (i = 0; i < UINT32_C(1) << root_bits; i++)
		pctrie_slot_init(&t->root[i], PCTRIE_LEAF(def_nh, PCTRIE_NO_ROUTE));

	return t;
}

/* The caller guarantees that no lookup uses the table any more. */
void
pctrie_free(void *dp)
{
	struct pctrie_tbl *t = dp;

	if (t == NULL)
		return;

	pctrie_pool_free(&t->pool);
	rte_free(t);
}

int
pctrie_rcu_qsbr_add(struct pctrie_tbl *t, struct rte_rcu_qsbr *v, bool sync)
{
	return pctrie_pool_rcu_qsbr_add(&t->pool, v, sync);
}
