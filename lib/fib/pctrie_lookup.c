/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <stdint.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_common.h>

#include "pctrie.h"

/*
 * Look one address up from its root entry: ip is the address in host byte
 * order, net_ip in network byte order.
 */
static inline uint64_t
ip4_lookup(const struct pctrie_tbl *t, uint32_t ip, rte_be32_t net_ip)
{
	uint8_t key[PCTRIE_KEY_MAX];

	pctrie_key_from_ip4(key, net_ip);

	return pctrie_walk(pctrie_load(&t->root[ip >> t->root_shift]), key, t->root_bytes);
}

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		next_hops[i] = ip4_lookup(dp, ips[i], rte_cpu_to_be_32(ips[i]));
}

void
pctrie_lookup_bulk4_be(void *dp, const uint32_t *ips, uint64_t *next_hops,
		       const unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		next_hops[i] = ip4_lookup(dp, rte_be_to_cpu_32(ips[i]), ips[i]);
}

static inline uint64_t
ip6_lookup_single(const struct pctrie_tbl *t, const uint8_t *key)
{
	return pctrie_walk(pctrie_load(&t->root[pctrie_root_index(key, t->root_shift)]), key,
			   t->root_bytes);
}

static __rte_noinline void
ip6_lookup_batch(const struct pctrie_tbl *t, const struct rte_ipv6_addr *ips,
	     uint64_t *next_hops, const unsigned int n)
{
	const unsigned int root_bytes = t->root_bytes;
	const pctrie_slot_t *root = t->root;
	const uint8_t shift = t->root_shift;
	unsigned int i;

	for (i = 0; i < n; i++)
		next_hops[i] = pctrie_walk(pctrie_load(&root[pctrie_root_index(ips[i].a, shift)]),
					   ips[i].a, root_bytes);
}

void
pctrie_lookup_bulk6(void *dp, const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n)
{
	const struct pctrie_tbl *t = dp;

	if (n == 1)
		next_hops[0] = ip6_lookup_single(t, ips[0].a);
	else
		ip6_lookup_batch(t, ips, next_hops, n);
}
