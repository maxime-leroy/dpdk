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

/*
 * IPv4 lookups. be: the addresses are in network byte order.
 *
 *   pctrie_lookup_bulk4(), pctrie_lookup_bulk4_be()
 *     one address:  ip4_dispatch_single()       by root size
 *                     ip4_lookup_single()       root and groups, in line
 *                       ip4_walk_single()       the rest, out of line
 *     several:      ip4_batch_host(), ip4_batch_be()
 *                     ip4_dispatch_batch()      by root size
 *                       ip4_lookup_batch()      prefetch of the root entries
 *                         ip4_lookup()          root and groups, in line
 *                           ip4_walk()          the rest, out of line
 */

static inline uint32_t
ip4_host(uint32_t addr, const bool be)
{
	return be ? rte_be_to_cpu_32(addr) : addr;
}

static inline rte_be32_t
ip4_net(uint32_t addr, const bool be)
{
	return be ? addr : rte_cpu_to_be_32(addr);
}

/* Resume the IPv4 walk at byte_idx when the inline lookup reaches a skip. */
static __rte_noinline uint64_t
ip4_walk(uint64_t e, rte_be32_t ip, unsigned int byte_idx)
{
	uint8_t key[PCTRIE_KEY_MAX];

	pctrie_key_from_ip4(key, ip);
	return pctrie_walk(e, key, byte_idx);
}

static __rte_noinline void
ip4_walk_single(uint64_t e, rte_be32_t ip, unsigned int byte_idx, uint64_t *next_hop)
{
	*next_hop = ip4_walk(e, ip, byte_idx);
}

static __rte_always_inline void
ip4_lookup_single(const pctrie_slot_t *root, uint32_t addr, const bool be,
	    const unsigned int root_bits, uint64_t *next_hop)
{
	unsigned int shift = PCTRIE_ROOT_WORD_BITS - root_bits;
	const uint32_t ip = ip4_host(addr, be);
	const struct pctrie_group *g;
	uint64_t e;

	e = pctrie_load(&root[ip >> shift]);
	while (shift != 0 && PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		shift -= PCTRIE_LEVEL_BITS;
		g = PCTRIE_GROUP_PTR(e);
		e = pctrie_load(&g->slots[(ip >> shift) & UINT8_MAX]);
		if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF)) {
			*next_hop = PCTRIE_NH(e);
			return;
		}
	}

	if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
		*next_hop = PCTRIE_NH(e);
	else
		ip4_walk_single(e, ip4_net(addr, be),
			     (PCTRIE_ROOT_WORD_BITS - shift) / PCTRIE_LEVEL_BITS, next_hop);
}

/* Look one address up: the root, the groups below it, then ip4_walk(). */
static __rte_always_inline uint64_t
ip4_lookup(const pctrie_slot_t *root, uint32_t addr, const bool be, const unsigned int root_bits)
{
	unsigned int shift = PCTRIE_ROOT_WORD_BITS - root_bits;
	const uint32_t ip = ip4_host(addr, be);
	const struct pctrie_group *g;
	uint64_t e;

	e = pctrie_load(&root[ip >> shift]);
	while (shift != 0 && PCTRIE_TAG(e) == PCTRIE_T_GROUP) {
		shift -= PCTRIE_LEVEL_BITS;
		g = PCTRIE_GROUP_PTR(e);
		e = pctrie_load(&g->slots[(ip >> shift) & UINT8_MAX]);
		if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
			return PCTRIE_NH(e);
	}

	if (likely(PCTRIE_TAG(e) == PCTRIE_T_LEAF))
		return PCTRIE_NH(e);

	return ip4_walk(e, ip4_net(addr, be),
			(PCTRIE_ROOT_WORD_BITS - shift) / PCTRIE_LEVEL_BITS);
}

/* Look several addresses up, prefetching their root entries PREFETCH_AHEAD lookups ahead. */
static __rte_always_inline void
ip4_lookup_batch(const struct pctrie_tbl *t, const uint32_t *ips, uint64_t *next_hops,
	     const unsigned int n, const bool be, const unsigned int root_bits)
{
	const unsigned int shift = PCTRIE_ROOT_WORD_BITS - root_bits;
	const unsigned int ahead = RTE_MIN(PREFETCH_AHEAD, n);
	const pctrie_slot_t *root = t->root;
	unsigned int i;

	for (i = 0; i < ahead; i++)
		rte_prefetch0(&root[ip4_host(ips[i], be) >> shift]);

	for (i = 0; i < n - ahead; i++) {
		rte_prefetch0(&root[ip4_host(ips[i + ahead], be) >> shift]);
		next_hops[i] = ip4_lookup(root, ips[i], be, root_bits);
	}

	for (; i < n; i++)
		next_hops[i] = ip4_lookup(root, ips[i], be, root_bits);
}

/* Keep root_bits constant in each specialization. */
static __rte_always_inline void
ip4_dispatch_batch(const struct pctrie_tbl *t, const uint32_t *ips, uint64_t *next_hops,
		     const unsigned int n, const bool be)
{
	switch (t->root_bits) {
	case PCTRIE_LEVEL_BITS:
		ip4_lookup_batch(t, ips, next_hops, n, be, PCTRIE_LEVEL_BITS);
		break;
	case 2 * PCTRIE_LEVEL_BITS:
		ip4_lookup_batch(t, ips, next_hops, n, be, 2 * PCTRIE_LEVEL_BITS);
		break;
	default:
		ip4_lookup_batch(t, ips, next_hops, n, be, PCTRIE_ROOT_BITS_MAX);
	}
}

static __rte_always_inline void
ip4_dispatch_single(const struct pctrie_tbl *t, uint32_t addr, const bool be, uint64_t *next_hop)
{
	switch (t->root_bits) {
	case PCTRIE_LEVEL_BITS:
		ip4_lookup_single(t->root, addr, be, PCTRIE_LEVEL_BITS, next_hop);
		break;
	case 2 * PCTRIE_LEVEL_BITS:
		ip4_lookup_single(t->root, addr, be, 2 * PCTRIE_LEVEL_BITS, next_hop);
		break;
	default:
		ip4_lookup_single(t->root, addr, be, PCTRIE_ROOT_BITS_MAX, next_hop);
	}
}

static __rte_noinline void
ip4_batch_host(const struct pctrie_tbl *t, const uint32_t *ips,
	     uint64_t *next_hops, const unsigned int n)
{
	ip4_dispatch_batch(t, ips, next_hops, n, false);
}

static __rte_noinline void
ip4_batch_be(const struct pctrie_tbl *t, const uint32_t *ips,
		uint64_t *next_hops, const unsigned int n)
{
	ip4_dispatch_batch(t, ips, next_hops, n, true);
}

void
pctrie_lookup_bulk4(void *dp, const uint32_t *ips, uint64_t *next_hops,
		    const unsigned int n)
{
	if (n == 1)
		ip4_dispatch_single(dp, ips[0], false, next_hops);
	else
		ip4_batch_host(dp, ips, next_hops, n);
}

void
pctrie_lookup_bulk4_be(void *dp, const uint32_t *ips, uint64_t *next_hops,
		       const unsigned int n)
{
	if (n == 1)
		ip4_dispatch_single(dp, ips[0], true, next_hops);
	else
		ip4_batch_be(dp, ips, next_hops, n);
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
