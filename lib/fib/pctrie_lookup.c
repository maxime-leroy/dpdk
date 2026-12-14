/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_prefetch.h>

#include "pctrie.h"

#define PREFETCH_AHEAD  15U

/* An address given to a lookup, in network byte order if be, in host byte order. */
static inline uint32_t
ip4_host(uint32_t addr, const bool be)
{
	return be ? rte_be_to_cpu_32(addr) : addr;
}

/* The same address in network byte order. */
static inline rte_be32_t
ip4_net(uint32_t addr, const bool be)
{
	return be ? addr : rte_cpu_to_be_32(addr);
}

/* The byte of ip after its root index, shift being the root_shift of the table. */
static inline uint8_t
ip4_byte_below_root(uint32_t ip, uint8_t shift)
{
	return (ip >> (shift - PCTRIE_LEVEL_BITS)) & UINT8_MAX;
}

/*
 * The IPv4 addresses that neither the root nor one group resolves: walk on
 * from the entry e of the key byte byte_idx.
 */
static __rte_noinline uint64_t
walk_ip4(uint64_t e, rte_be32_t ip, unsigned int byte_idx)
{
	uint8_t key[PCTRIE_KEY_MAX];

	pctrie_key_from_ip4(key, ip);
	return pctrie_walk(e, key, byte_idx);
}

/*
 * The entry of ip in the root, or in the group below the root when the root
 * entry is a group, and in byte_idx the index of the key byte it is for.
 */
static inline uint64_t
lookup4_entry(const struct pctrie_tbl *t, const pctrie_slot_t *root, uint8_t shift,
	      uint32_t ip, unsigned int *byte_idx)
{
	uint64_t e = pctrie_load(&root[ip >> shift]);
	const struct pctrie_group *g;

	*byte_idx = t->root_bytes;
	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		g = PCTRIE_PTR(e);
		e = pctrie_load(&g->slots[ip4_byte_below_root(ip, shift)]);
		(*byte_idx)++;
	}

	return e;
}

/* walk_ip4() for lookup_one4(), which ends with this call. */
static __rte_noinline void
walk_one_ip4(uint64_t e, rte_be32_t ip, unsigned int byte_idx, uint64_t *next_hop)
{
	*next_hop = walk_ip4(e, ip, byte_idx);
}

/* A single address, in network byte order if be: no prefetch and no stack frame. */
static inline void
lookup_one4(const struct pctrie_tbl *t, uint32_t addr, const bool be, uint64_t *next_hop)
{
	unsigned int byte_idx;
	uint64_t e;

	e = lookup4_entry(t, t->root, t->root_shift, ip4_host(addr, be), &byte_idx);
	if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
		*next_hop = PCTRIE_NH(e);
	else
		walk_one_ip4(e, ip4_net(addr, be), byte_idx, next_hop);
}

/*
 * The next hop of an address, in network byte order if be: from the root, the
 * group below it, or a walk.
 */
static inline uint64_t
lookup4(const struct pctrie_tbl *t, const pctrie_slot_t *root, uint8_t shift,
	uint32_t addr, const bool be)
{
	const uint32_t ip = ip4_host(addr, be);
	const struct pctrie_group *g;
	uint64_t e, e2;

	e = pctrie_load(&root[ip >> shift]);
	if (PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		g = PCTRIE_PTR(e);
		e2 = pctrie_load(&g->slots[ip4_byte_below_root(ip, shift)]);
		if (likely(PCTRIE_TAG(e2) == PCTRIE_T_LEAF))
			return PCTRIE_NH(e2);

		return walk_ip4(e2, ip4_net(addr, be), t->root_bytes + 1);
	}

	if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
		return PCTRIE_NH(e);

	return walk_ip4(e, ip4_net(addr, be), t->root_bytes);
}

/* Several addresses, whose root entries are prefetched PREFETCH_AHEAD lookups ahead. */
static __rte_always_inline void
lookup_bulk4(const struct pctrie_tbl *t, const uint32_t *ips,
	     uint64_t *next_hops, const unsigned int n, const bool be)
{
	const unsigned int ahead = RTE_MIN(PREFETCH_AHEAD, n);
	const pctrie_slot_t *root = t->root;
	const uint8_t shift = t->root_shift;
	unsigned int i;

	for (i = 0; i < ahead; i++)
		rte_prefetch0(&root[ip4_host(ips[i], be) >> shift]);

	for (i = 0; i < n - ahead; i++) {
		rte_prefetch0(&root[ip4_host(ips[i + ahead], be) >> shift]);
		next_hops[i] = lookup4(t, root, shift, ips[i], be);
	}

	for (; i < n; i++)
		next_hops[i] = lookup4(t, root, shift, ips[i], be);
}

/* Several addresses, out of line: lookup_one4() has no stack frame. */
static __rte_noinline void
lookup_many4(const struct pctrie_tbl *t, const uint32_t *ips,
	     uint64_t *next_hops, const unsigned int n)
{
	lookup_bulk4(t, ips, next_hops, n, false);
}

static __rte_noinline void
lookup_many4_be(const struct pctrie_tbl *t, const uint32_t *ips,
		uint64_t *next_hops, const unsigned int n)
{
	lookup_bulk4(t, ips, next_hops, n, true);
}

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n)
{
	if (n == 1)
		lookup_one4(dp, ips[0], false, next_hops);
	else
		lookup_many4(dp, ips, next_hops, n);
}

void
pctrie_lookup_bulk4_be(void *dp, const uint32_t *ips, uint64_t *next_hops,
		       const unsigned int n)
{
	if (n == 1)
		lookup_one4(dp, ips[0], true, next_hops);
	else
		lookup_many4_be(dp, ips, next_hops, n);
}

static inline uint64_t
lookup_one6(const struct pctrie_tbl *t, const uint8_t *key)
{
	return pctrie_walk(pctrie_load(&t->root[pctrie_root_index(key, t->root_shift)]), key,
			   t->root_bytes);
}

/* Several addresses walk one after the other, out of line: lookup_one6() has no stack frame. */
static __rte_noinline void
lookup_many6(const struct pctrie_tbl *t, const struct rte_ipv6_addr *ips,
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

/* A single address walks with no stack frame. */
void
pctrie_lookup_bulk6(void *dp, const struct rte_ipv6_addr *ips,
		    uint64_t *next_hops, const unsigned int n)
{
	const struct pctrie_tbl *t = dp;

	if (n == 1)
		next_hops[0] = lookup_one6(t, ips[0].a);
	else
		lookup_many6(t, ips, next_hops, n);
}
