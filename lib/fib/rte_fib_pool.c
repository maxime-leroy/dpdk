/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <stddef.h>

#include <eal_export.h>
#include <rte_errno.h>

#include <rte_fib_pool.h>

#include "pctrie.h"

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib_pool_create, 27.03)
struct rte_fib_pool *
rte_fib_pool_create(const char *name, int socket_id,
		    const struct rte_fib_pool_conf *conf)
{
	if (name == NULL || conf == NULL) {
		rte_errno = EINVAL;
		return NULL;
	}
	switch (conf->type) {
	case RTE_FIB_POOL_PCTRIE:
		return pctrie_pool_create(name, socket_id, conf->max_size);
	}
	rte_errno = EINVAL;
	return NULL;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib_pool_free, 27.03)
void
rte_fib_pool_free(struct rte_fib_pool *pool)
{
	if (pool == NULL)
		return;
	switch (pool->type) {
	case RTE_FIB_POOL_PCTRIE:
		pctrie_pool_release(pool);
		break;
	}
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib_pool_get_stats, 27.03)
int
rte_fib_pool_get_stats(struct rte_fib_pool *pool,
		       struct rte_fib_pool_stats *stats)
{
	if (pool == NULL || stats == NULL)
		return -EINVAL;
	switch (pool->type) {
	case RTE_FIB_POOL_PCTRIE:
		pctrie_pool_get_stats(pool, stats);
		return 0;
	}
	return -EINVAL;
}
