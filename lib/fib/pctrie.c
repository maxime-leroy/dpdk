/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

#include <rte_common.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include <rte_fib_pctrie.h>

#include "pctrie.h"

struct pctrie_tbl *
pctrie_create(const char *name, int socket_id,
	      const struct rte_fib_pctrie_conf *conf, uint64_t def_nh)
{
	uint8_t root_bits = PCTRIE_DEFAULT_ROOT_BITS;
	struct pctrie_tbl *t;
	uint32_t i;

	if (conf->root_bits != 0)
		root_bits = conf->root_bits;

	if ((conf->max_size != 0 && conf->max_size < RTE_FIB_PCTRIE_MIN_SIZE) ||
	    root_bits % PCTRIE_LEVEL_BITS != 0 ||
	    root_bits > PCTRIE_ROOT_BITS_MAX ||
	    conf->flags != 0 ||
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

	if (pctrie_pool_init(&t->pool, socket_id) != 0) {
		rte_free(t);
		rte_errno = EINVAL;
		return NULL;
	}

	t->root_bits = root_bits;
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

/* The table takes no route: every entry of its root holds the default next hop. */
static void
lookup_default(const struct pctrie_tbl *t, uint64_t *next_hops, unsigned int n)
{
	uint64_t nh = PCTRIE_NH(rte_atomic_load_explicit(&t->root[0], rte_memory_order_relaxed));
	unsigned int i;

	for (i = 0; i < n; i++)
		next_hops[i] = nh;
}

void
pctrie_lookup_bulk4(void *dp, __rte_unused const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n)
{
	lookup_default(dp, next_hops, n);
}

void
pctrie_lookup_bulk6(void *dp, __rte_unused const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n)
{
	lookup_default(dp, next_hops, n);
}
