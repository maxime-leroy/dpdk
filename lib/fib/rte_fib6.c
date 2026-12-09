/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2018 Vladimir Medvedkin <medvedkinv@gmail.com>
 * Copyright(c) 2019 Intel Corporation
 */

#include <stdint.h>
#include <string.h>
#include <sys/queue.h>

#include <eal_export.h>
#include <rte_eal_memconfig.h>
#include <rte_tailq.h>
#include <rte_errno.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_string_fns.h>

#include <rte_ip6.h>
#include <rte_rib6.h>
#include <rte_fib6.h>
#include <rte_fib_pctrie.h>

#include "pctrie.h"
#include "trie.h"
#include "fib_log.h"

TAILQ_HEAD(rte_fib6_list, rte_tailq_entry);
static struct rte_tailq_elem rte_fib6_tailq = {
	.name = "RTE_FIB6",
};
EAL_REGISTER_TAILQ(rte_fib6_tailq)

#if defined(RTE_LIBRTE_FIB_DEBUG)
#define FIB6_RETURN_IF_TRUE(cond, retval) do {		\
	if (cond)					\
		return retval;				\
} while (0)
#else
#define FIB6_RETURN_IF_TRUE(cond, retval)
#endif

struct rte_fib6 {
	char			name[RTE_FIB6_NAMESIZE];
	enum rte_fib6_type	type;	/**< Type of FIB struct */
	struct rte_rib6		*rib;	/**< RIB helper datastructure */
	void			*dp;	/**< pointer to the dataplane struct*/
	rte_fib6_lookup_fn_t	lookup;	/**< FIB lookup function */
	rte_fib6_modify_fn_t	modify; /**< modify FIB datastructure */
	uint64_t		def_nh;
	struct rte_fib6_group	*group;	/**< group the FIB belongs to */
};

struct rte_fib6_group {
	pctrie_group_lookup6_t	lookup;	/**< lookup, one FIB per IP */
	enum rte_fib6_type	type;	/**< Type of the FIBs */
	uint8_t			root_bits; /**< Root size of the FIBs */
	uint32_t		refcnt;	/**< the creator, and one per FIB */
};

static void
dummy_lookup(void *fib_p, const struct rte_ipv6_addr *ips,
	uint64_t *next_hops, const unsigned int n)
{
	unsigned int i;
	struct rte_fib6 *fib = fib_p;
	struct rte_rib6_node *node;

	for (i = 0; i < n; i++) {
		node = rte_rib6_lookup(fib->rib, &ips[i]);
		if (node != NULL)
			rte_rib6_get_nh(node, &next_hops[i]);
		else
			next_hops[i] = fib->def_nh;
	}
}

static int
dummy_modify(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	uint8_t depth, uint64_t next_hop, int op)
{
	struct rte_rib6_node *node;
	if ((fib == NULL) || (depth > RTE_IPV6_MAX_DEPTH))
		return -EINVAL;

	node = rte_rib6_lookup_exact(fib->rib, ip, depth);

	switch (op) {
	case RTE_FIB6_ADD:
		if (node == NULL)
			node = rte_rib6_insert(fib->rib, ip, depth);
		if (node == NULL)
			return -rte_errno;
		return rte_rib6_set_nh(node, next_hop);
	case RTE_FIB6_DEL:
		if (node == NULL)
			return -ENOENT;
		rte_rib6_remove(fib->rib, ip, depth);
		return 0;
	}
	return -EINVAL;
}

static int
init_dataplane(struct rte_fib6 *fib, __rte_unused int socket_id,
	struct rte_fib6_conf *conf)
{
	char dp_name[sizeof(void *)];

	snprintf(dp_name, sizeof(dp_name), "%p", fib);
	switch (conf->type) {
	case RTE_FIB6_DUMMY:
		fib->dp = fib;
		fib->lookup = dummy_lookup;
		fib->modify = dummy_modify;
		return 0;
	case RTE_FIB6_TRIE:
		fib->dp = trie_create(dp_name, socket_id, conf);
		if (fib->dp == NULL)
			return -rte_errno;
		fib->lookup = trie_get_lookup_fn(fib->dp, RTE_FIB6_LOOKUP_DEFAULT);
		fib->modify = trie_modify;
		return 0;
	case RTE_FIB6_PCTRIE:
		fib->dp = pctrie_create(dp_name, socket_id, conf->pctrie.conf,
			RTE_IPV6_ADDR_SIZE, conf->default_nh);
		if (fib->dp == NULL)
			return -rte_errno;
		if (conf->pctrie.conf != NULL) {
			struct rte_fib6_group *grp = conf->pctrie.conf->group6;

			/* the lookup of a group reads all its FIBs alike */
			if (conf->pctrie.conf->group != NULL || (grp != NULL &&
					(grp->type != fib->type ||
					grp->root_bits != pctrie_root_bits(fib->dp)))) {
				pctrie_free(fib->dp);
				return -EINVAL;
			}
			if (grp != NULL) {
				fib->group = grp;
				grp->refcnt++;
			}
		}
		fib->lookup = pctrie_lookup_bulk6;
		fib->modify = pctrie6_modify;
		return 0;
	default:
		return -EINVAL;
	}
	return 0;
}

RTE_EXPORT_SYMBOL(rte_fib6_add)
int
rte_fib6_add(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	uint8_t depth, uint64_t next_hop)
{
	if ((fib == NULL) || (ip == NULL) || (fib->modify == NULL) ||
			(depth > RTE_IPV6_MAX_DEPTH))
		return -EINVAL;
	return fib->modify(fib, ip, depth, next_hop, RTE_FIB6_ADD);
}

RTE_EXPORT_SYMBOL(rte_fib6_delete)
int
rte_fib6_delete(struct rte_fib6 *fib, const struct rte_ipv6_addr *ip,
	uint8_t depth)
{
	if ((fib == NULL) || (ip == NULL) || (fib->modify == NULL) ||
			(depth > RTE_IPV6_MAX_DEPTH))
		return -EINVAL;
	return fib->modify(fib, ip, depth, 0, RTE_FIB6_DEL);
}

RTE_EXPORT_SYMBOL(rte_fib6_lookup_bulk)
int
rte_fib6_lookup_bulk(struct rte_fib6 *fib,
	const struct rte_ipv6_addr *ips,
	uint64_t *next_hops, int n)
{
	FIB6_RETURN_IF_TRUE((fib == NULL) || (ips == NULL) ||
		(next_hops == NULL) || (fib->lookup == NULL), -EINVAL);
	fib->lookup(fib->dp, ips, next_hops, n);
	return 0;
}

static void
fib6_group_unref(struct rte_fib6_group *grp)
{
	if (--grp->refcnt == 0)
		rte_free(grp);
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib6_group_create, 27.03)
struct rte_fib6_group *
rte_fib6_group_create(const struct rte_fib6_group_conf *conf)
{
	pctrie_group_lookup6_t lookup;
	struct rte_fib6_group *grp;
	uint8_t root_bits;

	if (conf == NULL || conf->type > RTE_FIB6_PCTRIE) {
		rte_errno = EINVAL;
		return NULL;
	}
	if (conf->type != RTE_FIB6_PCTRIE) {
		rte_errno = ENOTSUP;
		return NULL;
	}
	root_bits = conf->pctrie.root_bits != 0 ? conf->pctrie.root_bits :
		PCTRIE_DEFAULT_ROOT_BITS;
	lookup = pctrie_group_lookup6(root_bits);
	if (lookup == NULL) {
		rte_errno = EINVAL;
		return NULL;
	}

	grp = rte_zmalloc("FIB6_GROUP", sizeof(*grp), RTE_CACHE_LINE_SIZE);
	if (grp == NULL) {
		rte_errno = ENOMEM;
		return NULL;
	}
	grp->lookup = lookup;
	grp->type = conf->type;
	grp->root_bits = root_bits;
	grp->refcnt = 1;
	return grp;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib6_group_free, 27.03)
void
rte_fib6_group_free(struct rte_fib6_group *grp)
{
	if (grp == NULL)
		return;
	fib6_group_unref(grp);
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib6_group_lookup_bulk, 27.03)
int
rte_fib6_group_lookup_bulk(struct rte_fib6_group *grp, void * const *dps,
			   const struct rte_ipv6_addr *ips, uint64_t *next_hops, int n)
{
	FIB6_RETURN_IF_TRUE(((grp == NULL) || (dps == NULL) || (ips == NULL) ||
		(next_hops == NULL)), -EINVAL);

	grp->lookup(dps, ips, next_hops, n);
	return 0;
}

RTE_EXPORT_SYMBOL(rte_fib6_create)
struct rte_fib6 *
rte_fib6_create(const char *name, int socket_id, struct rte_fib6_conf *conf)
{
	char mem_name[RTE_FIB6_NAMESIZE];
	int ret;
	struct rte_fib6 *fib = NULL;
	struct rte_rib6 *rib = NULL;
	struct rte_tailq_entry *te;
	struct rte_fib6_list *fib_list;
	struct rte_rib6_conf rib_conf;

	/* Check user arguments. */
	if ((name == NULL) || (conf == NULL) || (conf->max_routes < 0) ||
			(conf->type > RTE_FIB6_PCTRIE)) {
		rte_errno = EINVAL;
		return NULL;
	}

	rib_conf.ext_sz = conf->rib_ext_sz;
	rib_conf.max_nodes = conf->max_routes * 2;

	rib = rte_rib6_create(name, socket_id, &rib_conf);
	if (rib == NULL) {
		FIB_LOG(ERR,
			"Can not allocate RIB %s", name);
		return NULL;
	}

	snprintf(mem_name, sizeof(mem_name), "FIB6_%s", name);
	fib_list = RTE_TAILQ_CAST(rte_fib6_tailq.head, rte_fib6_list);

	rte_mcfg_tailq_write_lock();

	/* guarantee there's no existing */
	TAILQ_FOREACH(te, fib_list, next) {
		fib = (struct rte_fib6 *)te->data;
		if (strncmp(name, fib->name, RTE_FIB6_NAMESIZE) == 0)
			break;
	}
	fib = NULL;
	if (te != NULL) {
		rte_errno = EEXIST;
		goto exit;
	}

	/* allocate tailq entry */
	te = rte_zmalloc("FIB_TAILQ_ENTRY", sizeof(*te), 0);
	if (te == NULL) {
		FIB_LOG(ERR,
			"Can not allocate tailq entry for FIB %s", name);
		rte_errno = ENOMEM;
		goto exit;
	}

	/* Allocate memory to store the FIB data structures. */
	fib = rte_zmalloc_socket(mem_name,
		sizeof(struct rte_fib6), RTE_CACHE_LINE_SIZE, socket_id);
	if (fib == NULL) {
		FIB_LOG(ERR, "FIB %s memory allocation failed", name);
		rte_errno = ENOMEM;
		goto free_te;
	}

	rte_strlcpy(fib->name, name, sizeof(fib->name));
	fib->rib = rib;
	fib->type = conf->type;
	fib->def_nh = conf->default_nh;
	ret = init_dataplane(fib, socket_id, conf);
	if (ret < 0) {
		FIB_LOG(ERR,
			"FIB dataplane struct %s memory allocation failed",
			name);
		rte_errno = -ret;
		goto free_fib;
	}

	te->data = (void *)fib;
	TAILQ_INSERT_TAIL(fib_list, te, next);

	rte_mcfg_tailq_write_unlock();

	return fib;

free_fib:
	rte_free(fib);
free_te:
	rte_free(te);
exit:
	rte_mcfg_tailq_write_unlock();
	rte_rib6_free(rib);

	return NULL;
}

RTE_EXPORT_SYMBOL(rte_fib6_find_existing)
struct rte_fib6 *
rte_fib6_find_existing(const char *name)
{
	struct rte_fib6 *fib = NULL;
	struct rte_tailq_entry *te;
	struct rte_fib6_list *fib_list;

	fib_list = RTE_TAILQ_CAST(rte_fib6_tailq.head, rte_fib6_list);

	rte_mcfg_tailq_read_lock();
	TAILQ_FOREACH(te, fib_list, next) {
		fib = (struct rte_fib6 *) te->data;
		if (strncmp(name, fib->name, RTE_FIB6_NAMESIZE) == 0)
			break;
	}
	rte_mcfg_tailq_read_unlock();

	if (te == NULL) {
		rte_errno = ENOENT;
		return NULL;
	}

	return fib;
}

static void
free_dataplane(struct rte_fib6 *fib)
{
	switch (fib->type) {
	case RTE_FIB6_DUMMY:
		return;
	case RTE_FIB6_TRIE:
		trie_free(fib->dp);
		return;
	case RTE_FIB6_PCTRIE:
		pctrie_free(fib->dp);
		return;
	default:
		return;
	}
}

RTE_EXPORT_SYMBOL(rte_fib6_free)
void
rte_fib6_free(struct rte_fib6 *fib)
{
	struct rte_tailq_entry *te;
	struct rte_fib6_list *fib_list;

	if (fib == NULL)
		return;

	fib_list = RTE_TAILQ_CAST(rte_fib6_tailq.head, rte_fib6_list);

	rte_mcfg_tailq_write_lock();

	/* find our tailq entry */
	TAILQ_FOREACH(te, fib_list, next) {
		if (te->data == (void *)fib)
			break;
	}
	if (te != NULL)
		TAILQ_REMOVE(fib_list, te, next);

	rte_mcfg_tailq_write_unlock();

	free_dataplane(fib);
	if (fib->group != NULL)
		fib6_group_unref(fib->group);
	rte_rib6_free(fib->rib);
	rte_free(fib);
	rte_free(te);
}

RTE_EXPORT_SYMBOL(rte_fib6_get_dp)
void *
rte_fib6_get_dp(struct rte_fib6 *fib)
{
	return (fib == NULL) ? NULL : fib->dp;
}

RTE_EXPORT_SYMBOL(rte_fib6_get_rib)
struct rte_rib6 *
rte_fib6_get_rib(struct rte_fib6 *fib)
{
	return (fib == NULL) ? NULL : fib->rib;
}

RTE_EXPORT_SYMBOL(rte_fib6_select_lookup)
int
rte_fib6_select_lookup(struct rte_fib6 *fib,
	enum rte_fib6_lookup_type type)
{
	rte_fib6_lookup_fn_t fn;

	switch (fib->type) {
	case RTE_FIB6_TRIE:
		fn = trie_get_lookup_fn(fib->dp, type);
		if (fn == NULL)
			return -EINVAL;
		fib->lookup = fn;
		return 0;
	case RTE_FIB6_PCTRIE:
		return type == RTE_FIB6_LOOKUP_DEFAULT ? 0 : -EINVAL;
	default:
		return -EINVAL;
	}
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_fib6_rcu_qsbr_add, 25.11)
int
rte_fib6_rcu_qsbr_add(struct rte_fib6 *fib, struct rte_fib6_rcu_config *cfg)
{
	if (fib == NULL || cfg == NULL)
		return -EINVAL;

	switch (fib->type) {
	case RTE_FIB6_TRIE:
		return trie_rcu_qsbr_add(fib->dp, cfg, fib->name);
	case RTE_FIB6_PCTRIE:
		if (cfg->mode != RTE_FIB6_QSBR_MODE_DQ &&
				cfg->mode != RTE_FIB6_QSBR_MODE_SYNC)
			return -EINVAL;
		return pctrie_rcu_qsbr_add(fib->dp, cfg->v,
			cfg->mode == RTE_FIB6_QSBR_MODE_SYNC);
	default:
		return -ENOTSUP;
	}
}
