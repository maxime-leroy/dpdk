/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#define ALLOW_INTERNAL_API

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_errno.h>
#include <rte_fib.h>
#include <rte_fib6.h>
#include <rte_fib_pctrie.h>
#include <rte_ip.h>
#include <rte_ip6.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_pause.h>
#include <rte_random.h>
#include <rte_rcu_qsbr.h>
#include <rte_stdatomic.h>

#include "pctrie.h"
#include "test.h"

#define KEY_MAX         RTE_IPV6_ADDR_SIZE
#define DEF_NH          7
/* Addresses of a bulk lookup: more than its prefetch distance. */
#define BULK_PROBES     40
/* What a lookup must leave after the next hops it writes. */
#define GUARD_BYTE      0xa5
#define GUARD_WORD      (UINT64_C(0x0101010101010101) * GUARD_BYTE)
/* More lone routes than a pool of the smallest size holds. */
#define LONE_MAX        5000
/* Lone routes of the tests of the memory of a pool: many chunks of skips. */
#define GROW_ROUTES     20000
#define MAX_ROUTES      512
#define RAND_SEED       UINT64_C(88172645463325252)
#define BULK_MAX        64
/* values of a key byte */
#define BYTE_VALUES     (UINT8_MAX + 1)
#define POOL_SIZE       (64 * 1024)     /* kB */
/* The most bytes of a chunk of nodes, of any kind. */
#define CHUNK_MAX       RTE_MAX3(PCTRIE_GROUPS_PER_CHUNK * sizeof(struct pctrie_group), \
				 PCTRIE_SKIPS_PER_CHUNK * PCTRIE_SKIP_SIZE, \
				 PCTRIE_WIDE_SKIPS_PER_CHUNK * PCTRIE_WIDE_SKIP_SIZE)

/* A FIB of either family behind one set of helpers. */
struct tfib {
	bool v6;
	unsigned int key_len;
	void *fib;
	void *dp;
};

struct route {
	uint8_t key[KEY_MAX];
	uint8_t len;
	bool in;
	uint64_t nh;
};

/* Fill a key from hexadecimal digits, two per byte, the rest is zero. */
static void
key_from_hex(uint8_t *key, const char *hex)
{
	size_t len = strlen(hex);
	unsigned int i, v;
	int ret;

	RTE_VERIFY(len % 2 == 0 && len <= 2 * KEY_MAX);
	memset(key, 0, KEY_MAX);
	for (i = 0; i < len / 2; i++) {
		ret = sscanf(hex + 2 * i, "%2x", &v);
		RTE_VERIFY(ret == 1);
		key[i] = v;
	}
}

static struct route
route(const char *hex, uint8_t len, uint64_t nh)
{
	struct route r = { .len = len, .nh = nh };

	key_from_hex(r.key, hex);
	return r;
}

static uint32_t
to_ip4(const uint8_t *key)
{
	uint32_t be;

	memcpy(&be, key, sizeof(be));
	return rte_be_to_cpu_32(be);
}

static int
tfib_create_conf(struct tfib *f, const char *name, bool v6,
		 const struct rte_fib_pctrie_conf *pconf, uint64_t def_nh)
{
	static const struct rte_fib_pctrie_conf defaults;

	if (pconf == NULL)
		pconf = &defaults;

	f->v6 = v6;
	f->key_len = v6 ? 16 : 4;
	if (!v6) {
		struct rte_fib_conf conf = {
			.type = RTE_FIB_PCTRIE,
			.default_nh = def_nh,
			.max_routes = 1 << 16,
			.pctrie = *pconf,
		};

		f->fib = rte_fib_create(name, SOCKET_ID_ANY, &conf);
		f->dp = rte_fib_get_dp(f->fib);
	} else {
		struct rte_fib6_conf conf = {
			.type = RTE_FIB6_PCTRIE,
			.default_nh = def_nh,
			.max_routes = 1 << 16,
			.pctrie = *pconf,
		};

		f->fib = rte_fib6_create(name, SOCKET_ID_ANY, &conf);
		f->dp = rte_fib6_get_dp(f->fib);
	}

	return f->fib != NULL ? 0 : -rte_errno;
}

static int
tfib_create(struct tfib *f, const char *name, bool v6, uint8_t root_bits,
	    uint32_t max_size, uint64_t def_nh)
{
	struct rte_fib_pctrie_conf pconf = {
		.max_size = max_size,
		.root_bits = root_bits,
	};

	return tfib_create_conf(f, name, v6, &pconf, def_nh);
}

static void
tfib_free(struct tfib *f)
{
	if (!f->v6)
		rte_fib_free(f->fib);
	else
		rte_fib6_free(f->fib);
}

/* Check that neither an IPv4 nor an IPv6 FIB is created with that configuration. */
static bool
tfib_refused(const struct rte_fib_pctrie_conf *pconf, uint64_t def_nh)
{
	struct tfib f4, f6;
	int ret4, ret6;

	ret4 = tfib_create_conf(&f4, "pctrie_refused4", false, pconf, def_nh);
	if (ret4 == 0)
		tfib_free(&f4);

	ret6 = tfib_create_conf(&f6, "pctrie_refused6", true, pconf, def_nh);
	if (ret6 == 0)
		tfib_free(&f6);

	return ret4 == -EINVAL && ret6 == -EINVAL;
}

static int
tfib_add(struct tfib *f, const uint8_t *key, uint8_t len, uint64_t nh)
{
	struct rte_ipv6_addr a;

	if (!f->v6)
		return rte_fib_add(f->fib, to_ip4(key), len, nh);

	memcpy(a.a, key, sizeof(a.a));

	return rte_fib6_add(f->fib, &a, len, nh);
}

static int
tfib_del(struct tfib *f, const uint8_t *key, uint8_t len)
{
	struct rte_ipv6_addr a;

	if (!f->v6)
		return rte_fib_delete(f->fib, to_ip4(key), len);

	memcpy(a.a, key, sizeof(a.a));

	return rte_fib6_delete(f->fib, &a, len);
}

static uint64_t
tfib_lookup(struct tfib *f, const uint8_t *key)
{
	uint64_t nh = UINT64_MAX;
	struct rte_ipv6_addr a;
	uint32_t ip;

	if (!f->v6) {
		ip = to_ip4(key);
		rte_fib_lookup_bulk(f->fib, &ip, &nh, 1);
	} else {
		memcpy(a.a, key, sizeof(a.a));
		rte_fib6_lookup_bulk(f->fib, &a, &nh, 1);
	}

	return nh;
}

/* Look up n keys, up to BULK_MAX, with one call. */
static void
tfib_lookup_bulk(struct tfib *f, uint8_t (*key)[KEY_MAX], uint64_t *nh,
		 unsigned int n)
{
	struct rte_ipv6_addr a[BULK_MAX];
	uint32_t ip[BULK_MAX];
	unsigned int i;

	for (i = 0; i < n; i++) {
		ip[i] = to_ip4(key[i]);
		memcpy(a[i].a, key[i], sizeof(a[i].a));
	}

	if (!f->v6)
		rte_fib_lookup_bulk(f->fib, ip, nh, n);
	else
		rte_fib6_lookup_bulk(f->fib, a, nh, n);
}

static int
tfib_add_route(struct tfib *f, const struct route *r)
{
	return tfib_add(f, r->key, r->len, r->nh);
}

static int
tfib_del_route(struct tfib *f, const struct route *r)
{
	return tfib_del(f, r->key, r->len);
}

/* Return the memory taken from the system for the nodes of a FIB. */
static uint64_t
tfib_size(const struct tfib *f)
{
	const struct pctrie_tbl *t = f->dp;
	uint64_t size = 0;
	unsigned int kind;

	for (kind = 0; kind < PCTRIE_NB_KINDS; kind++)
		size += fib_chunks_count(&t->pool.allocs[kind]) *
			fib_chunks_chunk_size(&t->pool.allocs[kind]);
	return size;
}

static int
tfib_audit(const struct tfib *f, struct pctrie_audit *res)
{
	if (f->v6)
		return rte_fib6_pctrie_audit(f->fib, res);

	return rte_fib_pctrie_audit(f->fib, res);
}

/* Check that the table has its canonical shape and holds that many nodes. */
static int
tfib_expect(struct tfib *f, uint64_t groups, uint64_t skips)
{
	struct pctrie_audit audit;

	TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "table audit failed");
	TEST_ASSERT_EQUAL(audit.nb_groups, groups, "%" PRIu64 " groups, expected %" PRIu64,
			  audit.nb_groups, groups);
	TEST_ASSERT_EQUAL(audit.nb_skips, skips, "%" PRIu64 " skips, expected %" PRIu64,
			  audit.nb_skips, skips);
	return TEST_SUCCESS;
}

/* Check that the table holds no route: no node, and the default next hop in every root entry. */
static int
tfib_expect_empty(struct tfib *f)
{
	const struct pctrie_tbl *t = f->dp;
	uint32_t i;

	TEST_ASSERT_SUCCESS(tfib_expect(f, 0, 0), "nodes left");
	for (i = 0; i < UINT32_C(1) << t->root_bits; i++)
		TEST_ASSERT_EQUAL(pctrie_load(&t->root[i]), PCTRIE_LEAF(t->def_nh, PCTRIE_NO_ROUTE),
				  "root entry %u holds a route", i);

	return TEST_SUCCESS;
}

/* Check that the table has its canonical shape and return its digest. */
static int
tfib_digest(struct tfib *f, uint64_t *digest)
{
	struct pctrie_audit audit;

	*digest = 0;
	TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "table audit failed");
	*digest = audit.digest;

	return TEST_SUCCESS;
}

/* Create a FIB that writes every route, even the ones with the next hop of their covering route. */
static int
tfib_create_all(struct tfib *f, const char *name, bool v6, uint8_t root_bits,
		uint32_t max_size, uint64_t def_nh)
{
	struct rte_fib_pctrie_conf pconf = {
		.max_size = max_size,
		.flags = RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION,
		.root_bits = root_bits,
	};

	return tfib_create_conf(f, name, v6, &pconf, def_nh);
}

/* tbl8 groups of the DIR24_8 and TRIE FIBs that the results are compared with */
#define REF_TBL8        (1 << 14)

/* Create a FIB of the type that IPv4 or IPv6 had so far: DIR24_8 or TRIE. */
static int
tfib_create_ref(struct tfib *f, const char *name, bool v6, uint64_t def_nh)
{
	f->v6 = v6;
	f->key_len = v6 ? 16 : 4;
	f->dp = NULL;
	if (!v6) {
		struct rte_fib_conf conf = {
			.type = RTE_FIB_DIR24_8,
			.default_nh = def_nh,
			.max_routes = 1 << 16,
			.dir24_8 = {
				.nh_sz = RTE_FIB_DIR24_8_8B,
				.num_tbl8 = REF_TBL8,
			},
		};

		f->fib = rte_fib_create(name, SOCKET_ID_ANY, &conf);
	} else {
		struct rte_fib6_conf conf = {
			.type = RTE_FIB6_TRIE,
			.default_nh = def_nh,
			.max_routes = 1 << 16,
			.trie = {
				.nh_sz = RTE_FIB6_TRIE_8B,
				.num_tbl8 = REF_TBL8,
			},
		};

		f->fib = rte_fib6_create(name, SOCKET_ID_ANY, &conf);
	}

	return f->fib != NULL ? 0 : -rte_errno;
}

/*
 * A FIB counts, for all its routes, the nodes that a shadow FIB holding the
 * same routes and writing them all has in its table. The check of the shadow
 * itself compares its count with its table.
 */
static int
tfib_match_shadow(struct tfib *f, struct tfib *shadow)
{
	struct pctrie_audit audit, shadow_audit;

	TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "audit failed");
	TEST_ASSERT_SUCCESS(tfib_audit(shadow, &shadow_audit), "shadow audit failed");
	TEST_ASSERT(audit.nb_all_groups == shadow_audit.nb_groups &&
		    audit.nb_all_skips == shadow_audit.nb_skips,
		    "%" PRIu64 " groups and %" PRIu64 " skips counted for all the routes, "
		    "%" PRIu64 " and %" PRIu64 " in the shadow table",
		    audit.nb_all_groups, audit.nb_all_skips,
		    shadow_audit.nb_groups, shadow_audit.nb_skips);
	return TEST_SUCCESS;
}

static bool
covers(const struct route *r, const uint8_t *a)
{
	return rte_ipv6_addr_eq_prefix((const struct rte_ipv6_addr *)r->key,
				       (const struct rte_ipv6_addr *)a, r->len);
}

/* Return the next hop of the longest route of the set that covers a. */
static uint64_t
longest(const struct route *routes, unsigned int n, const uint8_t *a,
	uint64_t def_nh)
{
	uint64_t nh = def_nh;
	unsigned int i;
	int len = -1;

	for (i = 0; i < n; i++) {
		const struct route *r = &routes[i];

		if (r->in && r->len > len && covers(r, a)) {
			len = r->len;
			nh = r->nh;
		}
	}

	return nh;
}

/* Return the mask of a bit of a key in its byte: bit 0 is the highest bit of the first byte. */
static inline uint8_t
key_bit_mask(unsigned int bit)
{
	return 0x80 >> (bit % CHAR_BIT);
}

/* Clear the bits of a key of key_len bytes after its first len bits. */
static void
key_truncate(uint8_t *key, unsigned int len, unsigned int key_len)
{
	unsigned int bit;

	for (bit = len; bit < CHAR_BIT * key_len; bit++)
		key[bit / CHAR_BIT] &= ~key_bit_mask(bit);
}

/* Draw the bytes of a key among few values, so that keys often share their bytes. */
static void
key_random(uint8_t *key, unsigned int key_len)
{
	static const uint8_t alphabet[] = { 0, 1, 2, 128, 255 };
	unsigned int i;

	for (i = 0; i < key_len; i++)
		key[i] = alphabet[rte_rand() % RTE_DIM(alphabet)];
}

/*
 * Set the first two bytes of the key of the i-th route of a test: BYTE_VALUES
 * routes for each value of the first byte, from base on.
 */
static void
key_set_index(uint8_t *key, uint8_t base, unsigned int i)
{
	key[0] = base + i / BYTE_VALUES;
	key[1] = i % BYTE_VALUES;
}

/* Give the first and the last address of a prefix. */
static void
prefix_range(const struct route *r, unsigned int key_len, uint8_t *first,
	     uint8_t *last)
{
	unsigned int bit;

	memset(first, 0, KEY_MAX);
	memset(last, 0, KEY_MAX);
	memcpy(first, r->key, key_len);
	memcpy(last, r->key, key_len);
	for (bit = r->len; bit < CHAR_BIT * key_len; bit++) {
		first[bit / CHAR_BIT] &= ~key_bit_mask(bit);
		last[bit / CHAR_BIT] |= key_bit_mask(bit);
	}
}

/* Add delta (1 or -1) to an address; false when it wraps around. */
static bool
key_step(uint8_t *key, unsigned int key_len, int delta)
{
	/* the value of a byte that wrapped around: the carry goes on to the byte before */
	const uint8_t wrapped = delta > 0 ? 0x00 : 0xff;
	int i;

	for (i = key_len - 1; i >= 0; i--) {
		key[i] += delta;
		if (key[i] != wrapped)
			return true;
	}

	return false;
}

/* Addresses probed around a prefix. */
#define PREFIX_PROBES   4

/*
 * Give the addresses to probe around a prefix: its first one, the one before
 * it, its last one and the one after it. Return how many there are: the
 * address before the first one or after the last one of all is left out.
 */
static unsigned int
prefix_probes(const struct route *r, unsigned int key_len,
	      uint8_t probes[PREFIX_PROBES][KEY_MAX])
{
	uint8_t first[KEY_MAX], last[KEY_MAX];
	unsigned int n = 0;

	prefix_range(r, key_len, first, last);
	memcpy(probes[n++], first, KEY_MAX);
	memcpy(probes[n], first, KEY_MAX);
	if (key_step(probes[n], key_len, -1))
		n++;

	memcpy(probes[n++], last, KEY_MAX);
	memcpy(probes[n], last, KEY_MAX);
	if (key_step(probes[n], key_len, 1))
		n++;

	return n;
}

static int
test_invalid(void)
{
	struct rte_fib_pctrie_conf pconf = { .max_size = RTE_FIB_PCTRIE_MIN_SIZE - 1 };
	struct rte_fib_rcu_config rcu = { .v = NULL };
	uint8_t key[KEY_MAX] = {10};
	struct tfib f;

	TEST_ASSERT(tfib_refused(&pconf, DEF_NH), "FIB created with too small a pool");
	pconf.max_size = POOL_SIZE;
	pconf.flags = RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION << 1;
	TEST_ASSERT(tfib_refused(&pconf, DEF_NH), "FIB created with an unknown flag");
	pconf.flags = 0;
	pconf.reserved[0] = 1;
	TEST_ASSERT(tfib_refused(&pconf, DEF_NH), "FIB created with a reserved byte set");
	pconf.reserved[0] = 0;
	pconf.root_bits = 12;
	TEST_ASSERT(tfib_refused(&pconf, DEF_NH), "FIB created with a root of 12 bits");
	pconf.root_bits = 32;
	TEST_ASSERT(tfib_refused(&pconf, DEF_NH), "FIB created with a root of 32 bits");
	pconf.root_bits = 0;
	TEST_ASSERT(tfib_refused(&pconf, PCTRIE_MAX_NH + 1),
		    "FIB created with too large a default next hop");

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 0, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_EQUAL(tfib_add(&f, key, 8, PCTRIE_MAX_NH + 1), -EINVAL,
			  "next hop too large accepted");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), DEF_NH, "refused route is visible");
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, 8, PCTRIE_MAX_NH),
			    "largest next hop refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), PCTRIE_MAX_NH, "largest next hop");
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, 8, PCTRIE_MAX_NH),
			    "same route and next hop refused");
	TEST_ASSERT_EQUAL(tfib_del(&f, key, 9), -ENOENT, "absent route deleted");
	TEST_ASSERT_EQUAL(tfib_del(&f, key, 32), -ENOENT, "absent route deleted");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), PCTRIE_MAX_NH, "route lost");

	TEST_ASSERT_EQUAL(rte_fib_select_lookup(f.fib,
						RTE_FIB_LOOKUP_DIR24_8_SCALAR_MACRO), -EINVAL,
			  "DIR24_8 lookup selected");
	TEST_ASSERT_SUCCESS(rte_fib_select_lookup(f.fib, RTE_FIB_LOOKUP_DEFAULT),
			    "default lookup refused");
	TEST_ASSERT_EQUAL(rte_fib_rcu_qsbr_add(f.fib, &rcu), -EINVAL,
			  "RCU added without a QS variable");
	tfib_free(&f);

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 0, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_EQUAL(tfib_add(&f, key, 8, PCTRIE_MAX_NH + 1), -EINVAL,
			  "next hop too large accepted");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), DEF_NH, "refused route is visible");
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, 8, PCTRIE_MAX_NH),
			    "largest next hop refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), PCTRIE_MAX_NH, "largest next hop");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * One route alone, of every length around the root bits and the ends of the
 * address: its node count, the addresses at both ends of its range and the
 * ones right outside, then an empty table after the delete.
 */
static int
single_route(bool v6, uint8_t root_bits)
{
	unsigned int key_bits = v6 ? 128 : 32;
	const unsigned int lens[] = { 0, 1, root_bits - 1, root_bits, root_bits + 1,
		root_bits + 7, root_bits + 8, root_bits + 9, key_bits - 9,
		key_bits - 8, key_bits - 1, key_bits };
	uint8_t first[KEY_MAX], last[KEY_MAX], out[KEY_MAX];
	struct route r;
	unsigned int i;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, v6, root_bits, POOL_SIZE,
					DEF_NH), "FIB create failed");
	for (i = 0; i < RTE_DIM(lens); i++) {
		unsigned int len = lens[i];
		bool below_root = len > root_bits;
		unsigned int nb_bytes = below_root ? len / CHAR_BIT - root_bits / CHAR_BIT : 0;
		/* its whole bytes: a skip, or a group when they are too few for one */
		bool skip = nb_bytes >= PCTRIE_SKIP_MIN_BYTES;
		unsigned int group = (below_root && len % CHAR_BIT != 0) +
				     (nb_bytes != 0 && !skip);

		if (len > key_bits)
			continue;

		r = route("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", len, 1);
		prefix_range(&r, f.key_len, first, last);
		memcpy(r.key, first, KEY_MAX);

		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r), "add /%u failed", len);
		TEST_ASSERT_SUCCESS(tfib_expect(&f, group, skip), "nodes of a /%u", len);
		TEST_ASSERT_EQUAL(tfib_lookup(&f, first), 1, "first address of /%u", len);
		TEST_ASSERT_EQUAL(tfib_lookup(&f, last), 1, "last address of /%u", len);
		memcpy(out, first, KEY_MAX);
		if (key_step(out, f.key_len, -1))
			TEST_ASSERT_EQUAL(tfib_lookup(&f, out), DEF_NH,
					  "address before /%u", len);
		memcpy(out, last, KEY_MAX);
		if (key_step(out, f.key_len, 1))
			TEST_ASSERT_EQUAL(tfib_lookup(&f, out), DEF_NH,
					  "address after /%u", len);

		TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r), "delete /%u failed", len);
		TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty after /%u", len);
		TEST_ASSERT_EQUAL(tfib_lookup(&f, first), DEF_NH,
				  "/%u still there", len);
	}

	tfib_free(&f);

	return TEST_SUCCESS;
}

static int
test_single_route(void)
{
	static const uint8_t roots[] = { 8, 16 };
	unsigned int i;

	for (i = 0; i < RTE_DIM(roots); i++) {
		TEST_ASSERT_SUCCESS(single_route(false, roots[i]),
				    "IPv4, root of %u bits", roots[i]);
		TEST_ASSERT_SUCCESS(single_route(true, roots[i]),
				    "IPv6, root of %u bits", roots[i]);
	}

	return TEST_SUCCESS;
}

static int
test_single_route_root24(void)
{
	TEST_ASSERT_SUCCESS(single_route(false, 24), "IPv4, root of 24 bits");
	TEST_ASSERT_SUCCESS(single_route(true, 24), "IPv6, root of 24 bits");
	return TEST_SUCCESS;
}

/*
 * Two routes added to a table: the node counts when both are in, and the same
 * shape whatever the order they were added in or the one deleted first. The
 * table is back to what it was at the end.
 */
static int
route_pair(struct tfib *f, const struct route *a, const struct route *b,
	   uint64_t groups, uint64_t skips)
{
	uint64_t start, only_a, only_b, both, d;
	uint8_t first[KEY_MAX], last[KEY_MAX];
	struct pctrie_audit audit;

	TEST_ASSERT_SUCCESS(tfib_digest(f, &start), "table before");
	TEST_ASSERT_SUCCESS(tfib_add_route(f, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &only_a), "a alone");
	TEST_ASSERT_SUCCESS(tfib_del_route(f, a), "delete a");
	TEST_ASSERT_SUCCESS(tfib_add_route(f, b), "add b");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &only_b), "b alone");

	TEST_ASSERT_SUCCESS(tfib_add_route(f, a), "add a after b");
	TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "a and b");
	TEST_ASSERT(audit.nb_groups == groups && audit.nb_skips == skips,
		    "a and b: %" PRIu64 " groups and %" PRIu64 " skips",
		    audit.nb_groups, audit.nb_skips);
	both = audit.digest;

	/* the longest of the two wins on its range, at both ends */
	prefix_range(a->len > b->len ? a : b, f->key_len, first, last);
	TEST_ASSERT_EQUAL(tfib_lookup(f, first), a->len > b->len ? a->nh : b->nh,
			  "first address of the longest route");
	TEST_ASSERT_EQUAL(tfib_lookup(f, last), a->len > b->len ? a->nh : b->nh,
			  "last address of the longest route");

	TEST_ASSERT_SUCCESS(tfib_del_route(f, a), "delete a");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &d), "b left");
	TEST_ASSERT_EQUAL(d, only_b, "shape of b alone after deleting a");
	TEST_ASSERT_SUCCESS(tfib_del_route(f, b), "delete b");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &d), "table after");
	TEST_ASSERT_EQUAL(d, start, "table not back to what it was");

	TEST_ASSERT_SUCCESS(tfib_add_route(f, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_add_route(f, b), "add b after a");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &d), "a and b");
	TEST_ASSERT_EQUAL(d, both, "shape depends on the order of the adds");
	TEST_ASSERT_SUCCESS(tfib_del_route(f, b), "delete b");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &d), "a left");
	TEST_ASSERT_EQUAL(d, only_a, "shape of a alone after deleting b");
	TEST_ASSERT_SUCCESS(tfib_del_route(f, a), "delete a");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &d), "table after");
	TEST_ASSERT_EQUAL(d, start, "table not back to what it was");

	return TEST_SUCCESS;
}

/*
 * Every way a second route changes the skip of a first one. With a root of
 * 16 bits, 2001:db8:1111:2222:3333::/80 alone is one skip over 8 bytes.
 */
static int
test_skip_split(void)
{
	const struct {
		struct route r;
		uint64_t nb_groups, nb_skips, nb_wide;
		const char *what;
	} cases[] = {
		{ route("20010db81111", 48, 2), 0, 1, 1,
			"ends between two skipped bytes" },
		{ route("20010db81110", 44, 2), 1, 2, 0,
			"ends inside a skipped byte and covers the skip" },
		{ route("20010db811f0", 44, 2), 1, 2, 0,
			"ends inside a skipped byte, beside the skip" },
		{ route("20010db8111122223330", 76, 2), 1, 1, 0,
			"ends inside the last skipped byte and covers the skip" },
		{ route("20010db81111222233f0", 76, 2), 1, 1, 0,
			"ends inside the last skipped byte, beside the skip" },
		{ route("20010c", 22, 2), 1, 1, 0,
			"ends inside the first skipped byte and covers the skip" },
		{ route("2001f0", 22, 2), 1, 1, 0,
			"ends inside the first skipped byte, beside the skip" },
		{ route("20010db811112299", 64, 2), 1, 2, 0,
			"differs in a skipped byte and ends right after it" },
		{ route("20010db811112299000000000001", 112, 2), 1, 3, 0,
			"differs in a skipped byte and goes further" },
		{ route("2001ff", 24, 2), 1, 1, 0,
			"differs in the first skipped byte" },
		{ route("20010db8111122223344", 80, 2), 1, 1, 0,
			"differs in the last skipped byte" },
		{ route("20010db8111122223333aaaa", 96, 2), 0, 1, 1,
			"goes further than the skip" },
		{ route("20010db8111122223333aaa0", 92, 2), 1, 1, 1,
			"goes further than the skip and ends inside a byte" },
		{ route("2001", 16, 2), 0, 1, 0,
			"ends on the root slot of the skip" },
	};
	const struct route base = route("20010db8111122223333", 80, 1);
	struct pctrie_audit audit;
	unsigned int i;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &base), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "one skip");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &base), "delete failed");
	for (i = 0; i < RTE_DIM(cases); i++) {
		TEST_ASSERT_SUCCESS(route_pair(&f, &base, &cases[i].r,
					       cases[i].nb_groups, cases[i].nb_skips),
				    "second route %s", cases[i].what);
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &base), "add failed");
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &cases[i].r), "add failed");
		TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
		TEST_ASSERT_EQUAL(audit.nb_wide_skips, cases[i].nb_wide,
				  "%" PRIu64 " wide skips, second route %s", audit.nb_wide_skips,
				  cases[i].what);
		TEST_ASSERT_SUCCESS(tfib_del_route(&f, &cases[i].r), "delete failed");
		TEST_ASSERT_SUCCESS(tfib_del_route(&f, &base), "delete failed");
	}
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * Bytes that all the routes below share are a skip from PCTRIE_SKIP_MIN_BYTES
 * bytes on, and one group with one branch per byte when they are fewer: every
 * way a second route makes such a run of bytes longer or shorter, with a root
 * of 16 bits.
 */
static int
test_short_chains(void)
{
	const struct {
		struct route a, b;
		uint64_t nb_groups, nb_skips;
		const char *what;
	} cases[] = {
		{ route("20010d", 24, 1), route("20010d11", 32, 2), 0, 1,
			"one byte, then one more below" },
		{ route("20010d", 24, 1), route("20010d1122", 40, 2), 0, 1,
			"one byte, then two more below" },
		{ route("20010d", 24, 1), route("20010d10", 28, 2), 2, 0,
			"one byte, then a group below" },
		{ route("20010d", 24, 1), route("20010e", 24, 2), 1, 0,
			"one byte, and another value for it" },
		{ route("20010d", 24, 1), route("20010e11", 32, 2), 2, 0,
			"one byte, and one byte beside it" },
		{ route("20010d", 24, 1), route("20010e1122", 40, 2), 1, 1,
			"one byte, and two bytes beside it" },
		{ route("20010d11", 32, 1), route("20010d12", 32, 2), 2, 0,
			"two bytes, cut after the first" },
		{ route("20010d11", 32, 1), route("20010d1120", 36, 2), 1, 1,
			"two bytes, then a group below" },
		{ route("20010d11", 32, 1), route("20010e", 24, 2), 2, 0,
			"two bytes, cut at the first" },
		{ route("20010d1122", 40, 1), route("20010d12", 32, 2), 3, 0,
			"three bytes, cut at the second" },
		{ route("20010d1122", 40, 1), route("20010d1222", 40, 2), 4, 0,
			"three bytes, cut at the second by three bytes" },
		{ route("20010d1122", 40, 1), route("20010e", 24, 2), 1, 1,
			"three bytes, cut at the first" },
		{ route("20010d1122", 40, 1), route("20010d1123", 40, 2), 1, 1,
			"three bytes, cut at the last" },
		{ route("20010d112233", 48, 1), route("20010d1222", 40, 2), 3, 1,
			"four bytes, cut at the second" },
		{ route("20010d112233", 48, 1), route("20010d112333", 48, 2), 3, 1,
			"four bytes, cut at the third" },
	};
	unsigned int i;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	for (i = 0; i < RTE_DIM(cases); i++)
		TEST_ASSERT_SUCCESS(route_pair(&f, &cases[i].a, &cases[i].b, cases[i].nb_groups,
					       cases[i].nb_skips), "%s", cases[i].what);

	tfib_free(&f);

	return TEST_SUCCESS;
}

/* Check that the table has that many wide skips, and routes that can end inside a skip. */
static int
expect_wide(struct tfib *f, uint64_t wide, uint64_t inner_ends)
{
	struct pctrie_audit audit;

	TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_wide_skips, wide, "%" PRIu64 " wide skips, expected %" PRIu64,
			  audit.nb_wide_skips, wide);
	TEST_ASSERT_EQUAL(audit.nb_inner_ends, inner_ends,
			  "%" PRIu64 " inner ends, expected %" PRIu64, audit.nb_inner_ends,
			  inner_ends);
	return TEST_SUCCESS;
}

/* Look up key with its byte i set to v. */
static uint64_t
lookup_byte(struct tfib *f, const uint8_t *key, unsigned int i, uint8_t v)
{
	uint8_t k[KEY_MAX];

	memcpy(k, key, KEY_MAX);
	k[i] = v;
	return tfib_lookup(f, k);
}

/*
 * A skip inside which routes end is wide, with a miss leaf per byte, and gets
 * back to one leaf when the last of them goes. With a root of 16 bits, the
 * host route is one skip over 14 bytes.
 */
static int
test_wide_skip(void)
{
	const struct route host = route("20010db8111122220301198603031988", 128, 1);
	const struct route r64b = route("20010db811112222", 64, 4);
	const struct route r64h = route("20010db811112222", 64, 2);
	const struct route r64 = route("20010db811112222", 64, 3);
	const struct route r48c = route("20010db81111", 48, 5);
	const struct route r48 = route("20010db81111", 48, 2);
	const struct route v4host = route("0a010203", 32, 1);
	const struct route v4r16 = route("0a01", 16, 2);
	const uint8_t *k = host.key;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &host), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "host alone");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 0, 0), "host alone");

	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r48), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "a /48 inside");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 1), "a /48 inside");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r64), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "a /48 and a /64 inside");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 2), "a /48 and a /64 inside");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, k), 1, "host");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 3, 0xb9), DEF_NH, "outside the /48");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 6, 0x23), 2, "in the /48 only");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 9, 0x34), 3, "in the /64");

	/* a next hop change rewrites the leaves in place */
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r64b), "next hop change failed");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 2), "/64 changed");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 9, 0x34), 4, "in the changed /64");

	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r48), "delete failed");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 1), "the /64 left inside");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 6, 0x23), DEF_NH, "the /48 is gone");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 9, 0x34), 4, "in the /64");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r64), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "host alone again");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 0, 0), "host alone again");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 9, 0x34), DEF_NH, "the /64 is gone");

	/* a hidden route does not make the skip wide, but the pool owns it */
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r64h), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r48), "add failed");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 2), "a /64 hidden by the /48");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r48c), "next hop change failed");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 2), "the /64 shown");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 6, 0x23), 5, "in the /48 only");
	TEST_ASSERT_EQUAL(lookup_byte(&f, k, 9, 0x34), 2, "in the /64");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r48), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r64h), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &host), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 0, 0), "empty");
	tfib_free(&f);

	/* IPv4, root of 8 bits: the host route is one skip over 3 bytes */
	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 8, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &v4host), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &v4r16), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "IPv4 /16 inside");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 1, 1), "IPv4 /16 inside");
	TEST_ASSERT_EQUAL(lookup_byte(&f, v4host.key, 1, 2), DEF_NH, "outside the /16");
	TEST_ASSERT_EQUAL(lookup_byte(&f, v4host.key, 2, 3), 2, "in the /16");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, v4host.key), 1, "IPv4 host");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &v4r16), "delete failed");
	TEST_ASSERT_SUCCESS(expect_wide(&f, 0, 0), "IPv4 host alone");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * Routes that differ in the first bit of a byte share one group, the case a
 * per-route count of nodes gets wrong when it only looks at the parent.
 */
/*
 * The first four /24 below a /22 hold its leaf, the next four are routes with
 * the same next hop: a /23 added over each half only takes the place of the /22.
 */
static int
leaf_owner(struct tfib *f)
{
	uint8_t key[KEY_MAX] = { 10, 1 };
	unsigned int i;

	TEST_ASSERT_SUCCESS(tfib_add(f, key, 22, 1), "add /22");
	for (i = 4; i < 8; i++) {
		key[2] = i;
		TEST_ASSERT_SUCCESS(tfib_add(f, key, 24, 1), "add 10.1.%u.0/24", i);
	}

	for (i = 0; i < 8; i += 4) {
		key[2] = i;
		TEST_ASSERT_SUCCESS(tfib_add(f, key, 23, 2), "add 10.1.%u.0/23", i);
	}

	for (i = 0; i < 8; i++) {
		key[2] = i;
		TEST_ASSERT_EQUAL(tfib_lookup(f, key), i < 2 ? 2 : 1, "10.1.%u.0 after the /23", i);
	}

	return tfib_audit(f, NULL);
}

static int
siblings(uint8_t root_bits)
{
	/* below a root of 16 bits, the byte above the group is a group with one branch */
	const uint64_t groups = root_bits == 24 ? 1 : 2;
	const struct route l48 = route("20010db8aa00", 48, 1);
	const struct route r48 = route("20010db8aa80", 48, 2);
	const struct route p40 = route("20010db8aa", 40, 3);
	const struct route l32 = route("20010d00", 32, 1);
	const struct route r32 = route("20010d80", 32, 2);
	const struct route l4 = route("0a000100", 32, 1);
	const struct route r4 = route("0a000180", 32, 2);
	struct tfib f;
	int ret;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, root_bits, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l48, &r48, 1, 1), "two /48 under a /40");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l32, &r32, groups, 0), "two /32 under a /24");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &p40), "add failed");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l48, &r48, 1, 1),
			    "two /48 under a /40 route");
	tfib_free(&f);

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, root_bits, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l4, &r4, groups, 0), "two IPv4 /32 in a /24");
	ret = leaf_owner(&f);
	tfib_free(&f);

	return ret;
}

static int
test_siblings(void)
{
	return siblings(16);
}

static int
test_siblings_root24(void)
{
	return siblings(24);
}

/* Draw a dense set of prefixes: few byte values, half of the lengths on a byte. */
static unsigned int
gen_routes(struct route *routes, unsigned int n, unsigned int key_len)
{
	unsigned int i, j;

	memset(routes, 0, n * sizeof(*routes));
	for (i = 0; i < n; i++) {
		struct route *r = &routes[i];
		/* 45 lengths in 100 end on a byte, the others anywhere */
		bool on_byte = rte_rand() % 100 < 45;

		r->len = on_byte ? CHAR_BIT * (1 + rte_rand() % key_len) :
			 rte_rand() % (CHAR_BIT * key_len + 1);
		r->nh = 1 + rte_rand() % 3;
		key_random(r->key, key_len);
		key_truncate(r->key, r->len, key_len);

		for (j = 0; j < i; j++) {
			if (routes[j].len == r->len &&
			    memcmp(routes[j].key, r->key, KEY_MAX) == 0) {
				/* same prefix twice: draw this one again */
				i--;
				break;
			}
		}
	}

	return n;
}

/*
 * The same routes give the same table, whatever the order of the adds and
 * the deletes and next hop changes that happened on the way.
 */
static int
order_independence(bool v6, uint8_t root_bits, unsigned int n)
{
	static struct route routes[MAX_ROUTES];
	unsigned int i, j;
	struct tfib a, b;
	uint64_t ref, d;

	gen_routes(routes, n, v6 ? 16 : 4);
	TEST_ASSERT_SUCCESS(tfib_create(&a, "pctrie_order_a", v6, root_bits,
					POOL_SIZE, DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create(&b, "pctrie_order_b", v6, root_bits,
					POOL_SIZE, DEF_NH), "FIB create failed");

	for (i = 0; i < n; i++)
		TEST_ASSERT_SUCCESS(tfib_add_route(&a, &routes[i]), "add failed");

	TEST_ASSERT_SUCCESS(tfib_digest(&a, &ref), "reference table");

	/* b: random order, with another next hop first, some deleted on the way */
	for (i = 0; i < 4 * n; i++) {
		struct route *r = &routes[rte_rand() % n];

		if (!r->in) {
			TEST_ASSERT_SUCCESS(tfib_add(&b, r->key, r->len, r->nh + 10),
					    "add failed");
			r->in = true;
		} else if (rte_rand() % 2 == 0) {
			TEST_ASSERT_SUCCESS(tfib_del_route(&b, r), "delete failed");
			r->in = false;
		}
	}

	for (i = n; i > 0; i--) {
		j = (i - 1 + n / 2) % n;
		TEST_ASSERT_SUCCESS(tfib_add_route(&b, &routes[j]), "add failed");
	}

	TEST_ASSERT_SUCCESS(tfib_digest(&b, &d), "second table");
	TEST_ASSERT_EQUAL(d, ref, "same routes, different tables");

	tfib_free(&a);
	tfib_free(&b);

	return TEST_SUCCESS;
}

static int
test_order_independence(void)
{
	rte_srand(RAND_SEED);
	TEST_ASSERT_SUCCESS(order_independence(false, 8, 300), "IPv4, root 8");
	TEST_ASSERT_SUCCESS(order_independence(false, 16, 300), "IPv4, root 16");
	TEST_ASSERT_SUCCESS(order_independence(true, 8, 300), "IPv6, root 8");
	TEST_ASSERT_SUCCESS(order_independence(true, 16, 300), "IPv6, root 16");

	return TEST_SUCCESS;
}

/* Check that the addresses around each route of a set give the next hop of their longest match. */
static int
prefix_lookups_ok(struct tfib *f, const struct route *set, unsigned int n)
{
	uint8_t probes[PREFIX_PROBES][KEY_MAX];
	unsigned int i, k, nb_probes;

	for (i = 0; i < n; i++) {
		nb_probes = prefix_probes(&set[i], f->key_len, probes);
		for (k = 0; k < nb_probes; k++)
			TEST_ASSERT_EQUAL(tfib_lookup(f, probes[k]),
					  longest(set, n, probes[k], DEF_NH),
					  "wrong next hop near route %u", i);
	}

	return TEST_SUCCESS;
}

/*
 * Addresses looked up after each operation: around the route of the
 * operation, next to other routes, then anywhere.
 */
#define PROBES          16
#define PROBES_NEAR     6

/* Operations between two lookups around every route. */
#define PROBES_ALL_EVERY        256

/*
 * Random adds, deletes and next hop changes. Every lookup, alone or in bulk,
 * returns the longest match found by brute force, the table keeps its
 * canonical shape, and no node is left once every route is deleted.
 */
static int
random_ops(bool v6, uint8_t root_bits, unsigned int n, unsigned int ops,
	   unsigned int audit_every)
{
	static struct route routes[MAX_ROUTES];

	/* the probes, then the same in the reverse order */
	uint8_t a[2 * PROBES][KEY_MAX];
	uint64_t want[2 * PROBES], nh[2 * PROBES];
	unsigned int i, op, probe, nb_around;
	struct tfib f, shadow;

	gen_routes(routes, n, v6 ? 16 : 4);

	/* no limit: the memory grows during the operations */
	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_random", v6, root_bits, 0,
					DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_all(&shadow, "pctrie_shadow", v6, root_bits, 0,
					    DEF_NH), "FIB create failed");

	for (op = 0; op < ops; op++) {
		struct route *r = &routes[rte_rand() % n];

		if (!r->in || rte_rand() % 3 == 0) {
			/* few next hops: many routes have the one above them */
			r->nh = 1 + rte_rand() % 3;
			TEST_ASSERT_SUCCESS(tfib_add_route(&f, r), "add failed");
			TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, r), "add failed");
			r->in = true;
		} else {
			TEST_ASSERT_SUCCESS(tfib_del_route(&f, r), "delete failed");
			TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, r), "delete failed");
			r->in = false;
		}

		if ((op + 1) % audit_every == 0 || op + 1 == ops)
			TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow),
					    "after %u operations", op + 1);
		if ((op + 1) % PROBES_ALL_EVERY == 0 || op + 1 == ops)
			TEST_ASSERT_SUCCESS(prefix_lookups_ok(&f, routes, n),
					    "after %u operations", op + 1);

		nb_around = prefix_probes(r, f.key_len, a);
		for (probe = nb_around; probe < PROBES; probe++) {
			uint8_t *key = a[probe];

			memset(key, 0, KEY_MAX);
			if (probe < PROBES_NEAR) {
				/* next to a route */
				memcpy(key, routes[rte_rand() % n].key, f.key_len);
				key[f.key_len - 1] ^= rte_rand() & 1;
			} else {
				key_random(key, f.key_len);
			}
		}

		for (probe = 0; probe < PROBES; probe++) {
			uint8_t *key = a[probe];

			want[probe] = longest(routes, n, key, DEF_NH);
			TEST_ASSERT_EQUAL(tfib_lookup(&f, key), want[probe],
					  "lookup differs from the longest match");
			TEST_ASSERT_EQUAL(tfib_lookup(&shadow, key), want[probe],
					  "shadow lookup differs from the longest match");
			memcpy(a[2 * PROBES - 1 - probe], key, KEY_MAX);
			want[2 * PROBES - 1 - probe] = want[probe];
		}

		/* one bulk lookup, the walks of any length mixed */
		tfib_lookup_bulk(&f, a, nh, 2 * PROBES - 1);
		for (probe = 0; probe < 2 * PROBES - 1; probe++)
			TEST_ASSERT_EQUAL(nh[probe], want[probe],
					  "bulk lookup differs from the longest match");
		tfib_lookup_bulk(&shadow, a, nh, 2 * PROBES - 1);
		for (probe = 0; probe < 2 * PROBES - 1; probe++)
			TEST_ASSERT_EQUAL(nh[probe], want[probe],
					  "shadow bulk lookup differs from the longest match");
	}

	for (i = 0; i < n; i++) {
		if (!routes[i].in)
			continue;

		TEST_ASSERT_SUCCESS(tfib_del_route(&f, &routes[i]), "delete failed");
		TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, &routes[i]), "delete failed");
		routes[i].in = false;
	}

	TEST_ASSERT_SUCCESS(tfib_expect_empty(&f), "nodes left in an empty table");
	TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "empty");
	TEST_ASSERT_SUCCESS(tfib_expect_empty(&shadow), "nodes left in the shadow");
	tfib_free(&f);
	tfib_free(&shadow);

	return TEST_SUCCESS;
}

static int
test_random_ipv4(void)
{
	rte_srand(RAND_SEED);
	TEST_ASSERT_SUCCESS(random_ops(false, 8, 400, 20000, 1), "root 8");
	TEST_ASSERT_SUCCESS(random_ops(false, 16, 400, 20000, 10), "root 16");
	TEST_ASSERT_SUCCESS(random_ops(false, 24, 200, 6000, 1000), "root 24");

	return TEST_SUCCESS;
}

static int
test_random_ipv6(void)
{
	rte_srand(RAND_SEED);
	TEST_ASSERT_SUCCESS(random_ops(true, 8, 300, 10000, 1), "root 8");
	TEST_ASSERT_SUCCESS(random_ops(true, 16, 400, 20000, 10), "root 16");
	TEST_ASSERT_SUCCESS(random_ops(true, 24, 200, 6000, 1000), "root 24");

	return TEST_SUCCESS;
}

/* A short run of the same, for the fast tests. */
static int
test_random_quick(void)
{
	rte_srand(RAND_SEED);
	TEST_ASSERT_SUCCESS(random_ops(false, 8, 200, 1500, 1), "IPv4, root 8");
	TEST_ASSERT_SUCCESS(random_ops(true, 16, 200, 1500, 10), "IPv6, root 16");
	TEST_ASSERT_SUCCESS(random_ops(false, 24, 200, 1000, 1000), "IPv4, root 24");

	return TEST_SUCCESS;
}

/*
 * The same random updates applied to this FIB and to a DIR24_8 or TRIE FIB
 * give the same next hops, routes with the next hop of their covering route
 * included, and the audit recounts the nodes of all the routes from the RIB.
 */
static int
cross_check(bool v6, unsigned int n, unsigned int ops, unsigned int audit_every)
{
	static struct route routes[MAX_ROUTES];
	unsigned int i, op, probe;
	uint8_t key[KEY_MAX];
	struct tfib f, ref;

	gen_routes(routes, n, v6 ? 16 : 4);
	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_cross", v6, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_ref(&ref, "pctrie_cross_ref", v6, DEF_NH),
			    "reference FIB create failed");

	for (op = 0; op < ops; op++) {
		struct route *r = &routes[rte_rand() % n];

		if (!r->in || rte_rand() % 3 == 0) {
			/* few next hops: many routes have the one above them */
			r->nh = 1 + rte_rand() % 3;
			TEST_ASSERT_SUCCESS(tfib_add_route(&f, r), "add failed");
			TEST_ASSERT_SUCCESS(tfib_add_route(&ref, r), "reference add failed");
			r->in = true;
		} else {
			TEST_ASSERT_SUCCESS(tfib_del_route(&f, r), "delete failed");
			TEST_ASSERT_SUCCESS(tfib_del_route(&ref, r), "reference delete failed");
			r->in = false;
		}

		if ((op + 1) % audit_every == 0 || op + 1 == ops)
			TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "after %u updates", op + 1);

		for (probe = 0; probe < PROBES; probe++) {
			memset(key, 0, KEY_MAX);
			if (probe % 2 == 0) {
				/* next to a route */
				memcpy(key, routes[rte_rand() % n].key, f.key_len);
				key[f.key_len - 1] ^= rte_rand() & 1;
			} else {
				key_random(key, f.key_len);
			}

			TEST_ASSERT_EQUAL(tfib_lookup(&f, key), tfib_lookup(&ref, key),
					  "next hop differs from DIR24_8 or TRIE after %u updates",
					  op);
		}
	}

	for (i = 0; i < n; i++) {
		if (!routes[i].in)
			continue;

		TEST_ASSERT_SUCCESS(tfib_del_route(&f, &routes[i]), "delete failed");
		TEST_ASSERT_SUCCESS(tfib_del_route(&ref, &routes[i]), "reference delete failed");
		routes[i].in = false;
	}

	TEST_ASSERT_SUCCESS(tfib_expect_empty(&f), "nodes left in an empty table");
	tfib_free(&f);
	tfib_free(&ref);

	return TEST_SUCCESS;
}

static int
test_cross_check(void)
{
	rte_srand(RAND_SEED);
	TEST_ASSERT_SUCCESS(cross_check(false, 200, 3000, 50), "IPv4");
	TEST_ASSERT_SUCCESS(cross_check(true, 200, 3000, 50), "IPv6");

	return TEST_SUCCESS;
}

/*
 * A next hop change rewrites the leaves of the route in place: the shape is
 * the same, no node is taken nor removed, and the routes below keep theirs.
 */
static int
test_next_hop_change(void)
{
	const struct route host = route("20010db8111100000000000000000001", 128, 4);
	const struct route low = route("20010db8111122223333", 80, 3);
	const struct route mid = route("20010db81111", 48, 2);
	const struct route top = route("20010db8", 32, 1);
	uint8_t in_top[KEY_MAX], in_mid[KEY_MAX];
	struct pctrie_audit before, after;
	struct tfib f;

	key_from_hex(in_top, "20010db8ffff");
	key_from_hex(in_mid, "20010db81111ffff");
	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &top), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &mid), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &low), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &host), "add failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &before), "audit failed");

	TEST_ASSERT_SUCCESS(tfib_add(&f, mid.key, mid.len, 20), "change failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &after), "audit failed");
	TEST_ASSERT_EQUAL(after.nb_groups, before.nb_groups, "groups changed");
	TEST_ASSERT_EQUAL(after.nb_skips, before.nb_skips, "skips changed");
	TEST_ASSERT_EQUAL(after.nb_free_groups, before.nb_free_groups, "a group was taken");
	TEST_ASSERT_EQUAL(after.nb_free_skips, before.nb_free_skips, "a skip was taken");
	TEST_ASSERT_EQUAL(after.nb_waiting, 0, "a node was removed");

	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_mid), 20, "new next hop");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_top), 1, "covering route changed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, low.key), 3, "route below changed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, host.key), 4, "host route below changed");

	/* a delete gives the range back to the covering route */
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &mid), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_mid), 1, "covering next hop");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, low.key), 3, "route below changed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &top), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_mid), DEF_NH, "default next hop");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, host.key), 4, "host route below changed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * The RIB of the FIB refuses a route: the add fails and leaves the table as
 * it was, and the route is added once another one is deleted.
 */
static int
rib_full(bool v6)
{
	struct rte_fib_pctrie_conf pconf = { .root_bits = 8 };
	struct rte_fib6_conf conf6 = {
		.type = RTE_FIB6_PCTRIE,
		.default_nh = DEF_NH,
		.max_routes = 4,
		.pctrie = pconf,
	};
	struct rte_fib_conf conf = {
		.type = RTE_FIB_PCTRIE,
		.default_nh = DEF_NH,
		.max_routes = 4,
		.pctrie = pconf,
	};
	struct tfib f = { .v6 = v6, .key_len = v6 ? 16 : 4 };
	struct pctrie_audit before, after;
	uint8_t key[KEY_MAX] = {10};
	unsigned int n, i;
	int ret = 0;

	if (v6) {
		f.fib = rte_fib6_create(__func__, SOCKET_ID_ANY, &conf6);
		TEST_ASSERT_NOT_NULL(f.fib, "FIB create failed");
		f.dp = rte_fib6_get_dp(f.fib);
	} else {
		f.fib = rte_fib_create(__func__, SOCKET_ID_ANY, &conf);
		TEST_ASSERT_NOT_NULL(f.fib, "FIB create failed");
		f.dp = rte_fib_get_dp(f.fib);
	}

	/* host routes that share no more than their first byte */
	for (n = 0; n < 64; n++) {
		key[1] = n;
		key[f.key_len - 1] = 1;
		TEST_ASSERT_SUCCESS(tfib_audit(&f, &before),
				    "audit failed");
		ret = tfib_add(&f, key, CHAR_BIT * f.key_len, 100 + n);
		if (ret != 0)
			break;
	}

	TEST_ASSERT_EQUAL(ret, -ENOMEM, "add in a full RIB returned %d", ret);
	TEST_ASSERT(n >= 4, "RIB full after %u routes", n);
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &after), "audit failed");
	TEST_ASSERT(after.nb_groups == before.nb_groups && after.nb_skips == before.nb_skips &&
		    after.digest == before.digest, "refused add changed the table");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), DEF_NH, "refused route is visible");
	for (i = 0; i < n; i++) {
		key[1] = i;
		TEST_ASSERT_EQUAL(tfib_lookup(&f, key), 100 + i, "route %u lost", i);
	}

	key[1] = 0;
	TEST_ASSERT_SUCCESS(tfib_del(&f, key, CHAR_BIT * f.key_len), "delete failed");
	key[1] = n;
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, CHAR_BIT * f.key_len, 100 + n),
			    "add failed after a delete");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), 100 + n, "route not found");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");
	tfib_free(&f);

	return TEST_SUCCESS;
}

static int
test_rib_full(void)
{
	TEST_ASSERT_SUCCESS(rib_full(false), "IPv4");
	TEST_ASSERT_SUCCESS(rib_full(true), "IPv6");
	return TEST_SUCCESS;
}

/*
 * A pool of the smallest size: one chunk of groups, one chunk of skips.
 * A refused add leaves the table as it was, next hop changes and adds that
 * need no node still succeed, deletes never fail, and the nodes are reused.
 */
static int
test_full_pool(void)
{
	uint8_t key[KEY_MAX] = {0}, g[KEY_MAX] = {0};
	unsigned int lone, again, i;
	uint64_t before, after;
	struct tfib f;
	int ret = 0;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 16,
					RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH), "FIB create failed");

	/* two /32 of 10.0.0.0/24: one group, below a group with one branch */
	g[0] = 10;
	TEST_ASSERT_SUCCESS(tfib_add(&f, g, 32, 1), "add failed");
	g[3] = 1;
	TEST_ASSERT_SUCCESS(tfib_add(&f, g, 32, 2), "add failed");

	/* lone /32 routes, one skip each, until the pool refuses */
	for (lone = 0; lone < LONE_MAX; lone++) {
		key_set_index(key, 20, lone);
		key[2] = 7;
		key[3] = 7;
		ret = tfib_add(&f, key, 32, 3);
		if (ret != 0)
			break;
	}

	TEST_ASSERT_EQUAL(ret, -ENOSPC, "pool never full after %u routes", lone);
	TEST_ASSERT(lone > 100, "pool full after %u routes only", lone);
	TEST_ASSERT_SUCCESS(tfib_digest(&f, &before), "audit failed");
	TEST_ASSERT_EQUAL(tfib_add(&f, key, 32, 3), -ENOSPC, "second refusal");
	TEST_ASSERT_SUCCESS(tfib_digest(&f, &after), "audit failed");
	TEST_ASSERT_EQUAL(after, before, "a refused add changed the table");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), DEF_NH, "refused route is visible");

	key[0] = 20;
	key[1] = 0;
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 4), "next hop change refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key), 4, "next hop not changed");
	g[3] = 2;
	TEST_ASSERT_SUCCESS(tfib_add(&f, g, 32, 5),
			    "route inside an existing group refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, g), 5, "route not added");

	/* the groups become a skip, then disappear */
	for (i = 0; i < 3; i++) {
		g[3] = 2 - i;
		TEST_ASSERT_SUCCESS(tfib_del(&f, g, 32), "delete failed");
		TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");
	}

	for (i = 0; i < lone; i++) {
		key_set_index(key, 20, i);
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");

	/* the same routes fit again */
	for (again = 0; again < LONE_MAX; again++) {
		key_set_index(key, 20, again);
		if (tfib_add(&f, key, 32, 3) != 0)
			break;
	}

	TEST_ASSERT(again >= lone, "%u routes fit, then only %u", lone, again);
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * Groups run out before skips: the two groups of a pair of routes can still
 * become a skip when one of the routes is deleted, with no group nor skip left
 * to take.
 */
static int
test_full_pool_groups(void)
{
	uint8_t key[KEY_MAX] = {0};
	unsigned int pairs, i;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 16,
					RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH), "FIB create failed");

	/*
	 * two /32 that differ in their last byte: one group per pair, below a
	 * group with one branch for their third byte
	 */
	key[0] = 10;
	for (pairs = 0; pairs < 256; pairs++) {
		key[1] = pairs;
		key[3] = 0;
		if (tfib_add(&f, key, 32, 1) != 0)
			break;

		key[3] = 1;
		if (tfib_add(&f, key, 32, 2) != 0) {
			key[3] = 0;
			TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
			break;
		}
	}

	TEST_ASSERT(pairs > 10 && pairs < 256, "%u pairs fit", pairs);
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 2 * pairs, 0), "two groups per pair");

	for (i = 0; i < pairs; i++) {
		key[1] = i;
		key[3] = 1;
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
		key[3] = 0;
		TEST_ASSERT_EQUAL(tfib_lookup(&f, key), 1, "remaining route");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, pairs), "one skip per route");
	for (i = 0; i < pairs; i++) {
		key[1] = i;
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
	tfib_free(&f);

	return TEST_SUCCESS;
}

static struct rte_rcu_qsbr *
qs_create(void)
{
	struct rte_rcu_qsbr *v;

	v = rte_zmalloc(NULL, rte_rcu_qsbr_get_memsize(1), RTE_CACHE_LINE_SIZE);
	if (v != NULL)
		rte_rcu_qsbr_init(v, 1);

	return v;
}

/*
 * A reader of the RCU QS variable hold_qs on a worker lcore: online from
 * hold_start() until the time hold_until, without a quiescent state before.
 * hold_worker is its lcore, RTE_MAX_LCORE once it is stopped.
 */
static unsigned int hold_worker = RTE_MAX_LCORE;
static RTE_ATOMIC(uint64_t) hold_until;
static RTE_ATOMIC(bool) hold_offline;
static struct rte_rcu_qsbr *hold_qs;
static RTE_ATOMIC(bool) hold_online;

static int
hold_main(void *arg)
{
	RTE_SET_USED(arg);
	rte_rcu_qsbr_thread_online(hold_qs, 0);
	rte_atomic_store_explicit(&hold_online, true, rte_memory_order_release);
	while (rte_get_timer_cycles() <
	       rte_atomic_load_explicit(&hold_until, rte_memory_order_acquire))
		rte_pause();

	rte_atomic_store_explicit(&hold_offline, true, rte_memory_order_release);
	rte_rcu_qsbr_thread_offline(hold_qs, 0);

	return 0;
}

/* Before a test case: the RCU QS variable of the reader. */
static int
hold_setup(void)
{
	hold_qs = qs_create();
	TEST_ASSERT_NOT_NULL(hold_qs, "no memory");

	return TEST_SUCCESS;
}

/* Start the reader on a worker lcore: it stays online until told. */
static int
hold_start(void)
{
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}

	rte_atomic_store_explicit(&hold_until, UINT64_MAX, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&hold_online, false, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&hold_offline, false, rte_memory_order_relaxed);
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(hold_qs, 0), "register failed");
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(hold_main, NULL, worker),
			    "reader launch failed");
	hold_worker = worker;
	while (!rte_atomic_load_explicit(&hold_online, rte_memory_order_acquire))
		rte_pause();

	return TEST_SUCCESS;
}

/* Before a test case: the RCU QS variable, and its reader online. */
static int
hold_setup_online(void)
{
	TEST_ASSERT_SUCCESS(hold_setup(), "QSBR setup failed");

	return hold_start();
}

/* Tell the reader to go offline in ms milliseconds. */
static void
hold_release(unsigned int ms)
{
	rte_atomic_store_explicit(&hold_until,
				  rte_get_timer_cycles() + rte_get_timer_hz() * ms / 1000,
				  rte_memory_order_release);
}

/* Tell whether the reader has gone offline. */
static bool
hold_is_offline(void)
{
	return rte_atomic_load_explicit(&hold_offline, rte_memory_order_acquire);
}

/* Let the reader go offline now, and wait for it. */
static void
hold_stop(void)
{
	hold_release(0);
	rte_eal_wait_lcore(hold_worker);
	rte_rcu_qsbr_thread_unregister(hold_qs, 0);
	hold_worker = RTE_MAX_LCORE;
}

/*
 * After a test case: stop the reader that a failed assertion left online, and
 * free the RCU QS variable.
 */
static void
hold_teardown(void)
{
	if (hold_worker != RTE_MAX_LCORE)
		hold_stop();

	rte_free(hold_qs);
	hold_qs = NULL;
}

/*
 * With an RCU QS variable, removed nodes wait until the reader reports a
 * quiescent state. A reader that never does makes no update fail nor wait
 * as long as the pool has free nodes.
 */
static int
test_rcu(void)
{
	struct rte_fib6_rcu_config rcu6 = { .mode = RTE_FIB6_QSBR_MODE_SYNC + 1 };
	struct rte_fib_rcu_config rcu = { .mode = RTE_FIB_QSBR_MODE_SYNC + 1 };
	unsigned int i, round;
	uint8_t key[KEY_MAX] = {10};
	struct pctrie_audit audit;
	struct tfib f, f6;

	rcu.v = hold_qs;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 24, POOL_SIZE, DEF_NH),
			    "FIB create failed");

	/* nodes removed before a reader is declared are free at once */
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 1), "add failed");
	TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
	TEST_ASSERT_EQUAL(rte_fib_rcu_qsbr_add(f.fib, &rcu), -EINVAL,
			  "unknown RCU mode accepted");
	TEST_ASSERT_SUCCESS(tfib_create(&f6, "pctrie_rcu6", true, 16, POOL_SIZE,
					DEF_NH), "FIB create failed");
	rcu6.v = rcu.v;
	TEST_ASSERT_EQUAL(rte_fib6_rcu_qsbr_add(f6.fib, &rcu6), -EINVAL,
			  "unknown RCU mode accepted");
	tfib_free(&f6);
	rcu.mode = RTE_FIB_QSBR_MODE_DQ;
	TEST_ASSERT_SUCCESS(rte_fib_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, 0, "node waiting without a reader");
	TEST_ASSERT_EQUAL(rte_fib_rcu_qsbr_add(f.fib, &rcu), -EEXIST,
			  "RCU added twice");

	for (round = 0; round < 500; round++) {
		for (i = 0; i < 8; i++) {
			key[3] = i;
			TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 1), "add failed");
		}

		for (i = 0; i < 8; i++) {
			key[3] = i;
			TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
		}
	}

	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_groups + audit.nb_skips, 0, "nodes still in the table");
	TEST_ASSERT(audit.nb_waiting >= 500, "only %" PRIu64 " nodes wait for the reader",
		    audit.nb_waiting);

	hold_stop();
	key[3] = 0;
	TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 1), "add failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, 0, "nodes not taken back after a grace period");

	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * In blocking mode every update waits for the readers: with none online, a
 * removed node is free as soon as the update returns.
 */
static int
test_rcu_sync(void)
{
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_SYNC };
	const struct route a = route("20010db8aa00", 48, 1);
	const struct route b = route("20010db8aa80", 48, 2);
	struct pctrie_audit audit;
	struct tfib f;
	int ret;

	rcu.v = hold_qs;
	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");

	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &a), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &b), "add failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, 0, "node waiting after a blocking add");

	/* the delete removes the group of a and b, and waits for the reader */
	ret = hold_start();
	if (ret != TEST_SUCCESS) {
		tfib_free(&f);
		return ret;
	}

	hold_release(100);
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &a), "delete failed");
	TEST_ASSERT(hold_is_offline(), "the delete did not wait for the reader");
	hold_stop();
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &b), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, 0, "node waiting after a blocking delete");
	TEST_ASSERT_EQUAL(audit.nb_groups + audit.nb_skips, 0, "nodes left");

	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * When the pool is empty but removed nodes wait for readers that are gone,
 * an add takes them back instead of failing.
 */
static int
test_rcu_pool_exhausted(void)
{
	struct rte_fib_rcu_config rcu = { .mode = RTE_FIB_QSBR_MODE_DQ };
	uint8_t key[KEY_MAX] = {20, 0, 7, 7};
	unsigned int lone, again, i;
	struct pctrie_audit audit;
	struct tfib f;
	int ret;

	rcu.v = hold_qs;

	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_exhausted", false, 16,
					RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");

	for (lone = 0; lone < LONE_MAX; lone++) {
		key_set_index(key, 20, lone);
		ret = tfib_add(&f, key, 32, 3);
		if (ret != 0)
			break;
	}

	TEST_ASSERT_EQUAL(ret, -ENOSPC, "add %u: %d instead of -ENOSPC", lone, ret);

	/* every skip now waits for the reader, which never reports */
	for (i = 0; i < lone; i++) {
		key_set_index(key, 20, i);
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, lone, "%" PRIu64 " nodes waiting", audit.nb_waiting);

	/* the adds take the skips that wait, after the reader goes offline */
	hold_release(100);
	for (again = 0; again < lone; again++) {
		key_set_index(key, 20, again);
		TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 3),
				    "add %u refused although nodes only wait", again);
	}

	TEST_ASSERT(hold_is_offline(), "a node was taken while the reader was online");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");

	hold_stop();
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * A delete that merges two skips, with a pool at its limit where one skip
 * is free and the others wait for the reader: the delete waits for the
 * reader to go offline rather than take a skip that is not free.
 */
static int
test_rcu_short_delete(void)
{
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	/* b splits the skip of a; c1 and c2 make a group */
	const struct route c1 = route("3100000001", 40, 3);
	const struct route c2 = route("3100000002", 40, 4);
	const struct route a = route("30000101010101", 56, 1);
	const struct route b = route("30000101020101", 56, 2);
	unsigned int lone, i;
	uint8_t key[KEY_MAX] = {0};
	struct pctrie_audit audit;
	struct tfib f;
	int ret;

	rcu.v = hold_qs;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, RTE_FIB_PCTRIE_MIN_SIZE,
					DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &c1), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &c2), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &a), "add failed");

	/* lone /128 routes, one skip each, until no chunk of skips can be taken */
	key[15] = 1;
	for (lone = 0; lone < LONE_MAX; lone++) {
		key_set_index(key, 0x40, lone);
		ret = tfib_add(&f, key, 128, 5);
		if (ret != 0)
			break;
	}

	TEST_ASSERT_EQUAL(ret, -ENOSPC, "add %u: %d instead of -ENOSPC", lone, ret);
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_free_skips, 4, "%" PRIu64 " free skips, not one per group + 3",
			  audit.nb_free_skips);

	/* from now on, the removed skips wait for the reader */
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");
	for (i = 0; i < 3; i++) {
		key_set_index(key, 0x40, i);
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 128), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &b), "add failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_free_skips, 1, "%" PRIu64 " free skips", audit.nb_free_skips);
	TEST_ASSERT_EQUAL(audit.nb_waiting, 4, "%" PRIu64 " nodes waiting", audit.nb_waiting);

	/* deleting b takes two skips */
	hold_release(100);
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &b), "delete failed");
	TEST_ASSERT(hold_is_offline(), "a skip was taken while the reader was online");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, b.key), DEF_NH, "deleted route visible");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, a.key), 1, "route lost");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");

	hold_stop();
	tfib_free(&f);

	return TEST_SUCCESS;
}

/* Set the key of the lone /128 route i under 5000::/8, also the key of its /64. */
static void
lone_key(uint8_t *key, unsigned int i)
{
	memset(key, 0, KEY_MAX);
	key[0] = 0x50;
	key[1] = i;
	key[15] = 1;
}

/*
 * Add lone /128 routes, each with a /64 that ends inside its skip and is
 * deleted, until the pool has 2 free wide skips: the wide skips the /64 take
 * and give back wait for the reader. *lone counts the /128.
 */
static int
wide_skips_wait(struct tfib *f, unsigned int *lone)
{
	struct pctrie_audit audit;
	uint8_t key[KEY_MAX];

	for (;;) {
		TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "audit failed");
		if (audit.nb_free_wide_skips <= 2)
			break;

		TEST_ASSERT(*lone < BYTE_VALUES, "%" PRIu64 " free wide skips left",
			    audit.nb_free_wide_skips);
		lone_key(key, (*lone)++);
		TEST_ASSERT_SUCCESS(tfib_add(f, key, 128, 5), "add failed");
		TEST_ASSERT_SUCCESS(tfib_add(f, key, 64, 6), "add failed");
		TEST_ASSERT_SUCCESS(tfib_del(f, key, 64), "delete failed");
	}

	TEST_ASSERT_EQUAL(audit.nb_free_wide_skips, 2, "%" PRIu64 " free wide skips",
			  audit.nb_free_wide_skips);

	return TEST_SUCCESS;
}

/*
 * Updates that take more wide skips than are free, the others waiting for
 * the reader: a delete that merges two wide skips, and adds of routes that
 * end inside a skip, one wide skip each, make free the wide skips they take.
 */
static int
test_rcu_short_wide(void)
{
	/* a group between two wide skips, and b on its other branch */
	const struct route r[] = {
		route("60001122", 32, 1),
		route("6000112233445566778899aa", 96, 2),
		route("6000112233445566778899aabbccddee", 128, 3),
	};
	const struct route b = route("6000112233447766778899aabbccddee", 128, 4);
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	unsigned int lone = 0, i;
	struct pctrie_audit audit;
	uint8_t key[3][KEY_MAX];
	struct tfib f;

	rcu.v = hold_qs;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");
	for (i = 0; i < RTE_DIM(r); i++)
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r[i]), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &b), "add failed");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_wide_skips, 2, "%" PRIu64 " wide skips", audit.nb_wide_skips);

	/* one wide skip left free, and deleting b takes two */
	TEST_ASSERT_SUCCESS(wide_skips_wait(&f, &lone), "wide skips not waiting");
	lone_key(key[0], lone++);
	TEST_ASSERT_SUCCESS(tfib_add(&f, key[0], 128, 5), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add(&f, key[0], 64, 6), "add failed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &b), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, b.key), 1, "deleted route visible");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, r[2].key), 3, "route lost");

	/* three /64 that end inside a skip, after their /128 */
	TEST_ASSERT_SUCCESS(wide_skips_wait(&f, &lone), "wide skips not waiting");
	for (i = 0; i < RTE_DIM(key); i++) {
		lone_key(key[i], lone++);
		TEST_ASSERT_SUCCESS(tfib_add(&f, key[i], 128, 5), "add failed");
	}

	for (i = 0; i < RTE_DIM(key); i++)
		TEST_ASSERT_SUCCESS(tfib_add(&f, key[i], 64, 6), "add failed");

	key[0][15] = 2;
	TEST_ASSERT_EQUAL(tfib_lookup(&f, key[0]), 6, "/64 not added");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");

	hold_stop();
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * A reader thread looks up addresses of stable routes while the writer adds
 * and deletes routes that split and merge the nodes on their paths: it must
 * always get the next hops of the stable routes. It looks them up in one
 * bulk, whose walks end at different depths.
 */
#define READER_UPDATES  30000
#define READER_PROBES   32

static struct tfib reader_fib;
static struct rte_rcu_qsbr *reader_qs;
static struct rte_ipv6_addr reader_probe[READER_PROBES];
static uint32_t reader_probe4[READER_PROBES];
static uint64_t reader_want[READER_PROBES];
static RTE_ATOMIC(bool) reader_stop;
static RTE_ATOMIC(uint64_t) reader_errors;
static RTE_ATOMIC(uint64_t) reader_lookups;

static int
reader_main(void *arg)
{
	uint64_t nh[READER_PROBES];
	unsigned int i;

	RTE_SET_USED(arg);
	rte_rcu_qsbr_thread_register(reader_qs, 0);
	rte_rcu_qsbr_thread_online(reader_qs, 0);
	while (!rte_atomic_load_explicit(&reader_stop, rte_memory_order_relaxed)) {
		if (reader_fib.v6)
			rte_fib6_lookup_bulk(reader_fib.fib, reader_probe, nh, READER_PROBES);
		else
			rte_fib_lookup_bulk(reader_fib.fib, reader_probe4, nh, READER_PROBES);

		for (i = 0; i < READER_PROBES; i++) {
			if (nh[i] != reader_want[i]) {
				rte_atomic_fetch_add_explicit(&reader_errors, 1,
							      rte_memory_order_relaxed);
				break;
			}
		}

		rte_atomic_fetch_add_explicit(&reader_lookups, 1,
					      rte_memory_order_relaxed);
		rte_rcu_qsbr_quiescent(reader_qs, 0);
	}

	rte_rcu_qsbr_thread_offline(reader_qs, 0);
	rte_rcu_qsbr_thread_unregister(reader_qs, 0);

	return 0;
}

/* Set the addresses the reader looks up, in the stable routes, and the next hops it must get. */
static void
reader_set_probes(const struct route *stable, unsigned int nb_stable)
{
	unsigned int i;

	for (i = 0; i < READER_PROBES; i++) {
		const struct route *r = &stable[i % nb_stable];
		uint8_t key[KEY_MAX];

		memcpy(key, r->key, KEY_MAX);
		if (r->len < CHAR_BIT * reader_fib.key_len)
			key[reader_fib.key_len - 1] = i;

		memcpy(reader_probe[i].a, key, KEY_MAX);
		reader_probe4[i] = to_ip4(key);
		reader_want[i] = r->nh;
	}
}

/* Start the reader on a worker lcore. */
static int
reader_start(unsigned int worker)
{
	rte_atomic_store_explicit(&reader_stop, false, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&reader_errors, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&reader_lookups, 0, rte_memory_order_relaxed);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(reader_main, NULL, worker),
			    "reader launch failed");

	return TEST_SUCCESS;
}

/* Stop the reader, then check that it ran and always got the next hops it wanted. */
static int
reader_finish(unsigned int worker)
{
	/* the reader stops before any check can return */
	rte_atomic_store_explicit(&reader_stop, true, rte_memory_order_relaxed);
	rte_eal_wait_lcore(worker);

	TEST_ASSERT(rte_atomic_load_explicit(&reader_lookups, rte_memory_order_relaxed) > 0,
		    "the reader did not run");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&reader_errors, rte_memory_order_relaxed), 0,
			  "the reader got a wrong next hop");

	return TEST_SUCCESS;
}

static int
rcu_reader(bool v6, uint8_t root_bits, const struct route *stable,
	   unsigned int nb_stable, struct route *churn, unsigned int nb_churn)
{
	struct rte_fib6_rcu_config rcu6 = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	struct rte_fib_rcu_config rcu4 = { .mode = RTE_FIB_QSBR_MODE_DQ };
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	unsigned int i;
	int ret;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}

	reader_qs = qs_create();
	TEST_ASSERT_NOT_NULL(reader_qs, "no memory");
	rcu4.v = reader_qs;
	rcu6.v = reader_qs;
	TEST_ASSERT_SUCCESS(tfib_create(&reader_fib, "pctrie_reader", v6, root_bits,
					POOL_SIZE, DEF_NH), "FIB create failed");
	ret = v6 ? rte_fib6_rcu_qsbr_add(reader_fib.fib, &rcu6) :
		   rte_fib_rcu_qsbr_add(reader_fib.fib, &rcu4);
	TEST_ASSERT_SUCCESS(ret, "RCU add failed");
	for (i = 0; i < nb_stable; i++)
		TEST_ASSERT_SUCCESS(tfib_add_route(&reader_fib, &stable[i]),
				    "add failed");

	reader_set_probes(stable, nb_stable);
	TEST_ASSERT_SUCCESS(reader_start(worker), "reader not started");

	rte_srand(RAND_SEED);
	for (i = 0; i < READER_UPDATES && ret == 0; i++) {
		struct route *r = &churn[rte_rand() % nb_churn];

		if (!r->in)
			ret = tfib_add_route(&reader_fib, r);
		else
			ret = tfib_del_route(&reader_fib, r);

		r->in = !r->in;
	}

	TEST_ASSERT_SUCCESS(reader_finish(worker), "the reader failed");
	TEST_ASSERT_SUCCESS(ret, "update failed: %d", ret);
	TEST_ASSERT_SUCCESS(tfib_audit(&reader_fib, NULL), "audit failed");
	tfib_free(&reader_fib);
	rte_free(reader_qs);

	return TEST_SUCCESS;
}

static int
test_rcu_reader(void)
{
	const struct route stable[] = {
		route("20010db8111122223333", 80, 1),
		route("3fff", 16, 3),
		route("20010db8111122223333555500000001", 128, 4),
	};

	/* none of them is longer than a stable route on the probed addresses */
	struct route churn[] = {
		route("20010db81111", 48, 2),
		route("20010db81110", 44, 2),
		route("20010db811f0", 44, 2),
		route("20010db8111122223330", 76, 2),
		route("20010db81111222233f0", 76, 2),
		route("20010c", 22, 2),
		route("20010db811112299", 64, 2),
		route("20010db811112299000000000001", 112, 2),
		route("2001ff", 24, 2),
		route("20010db8111122223344", 80, 2),
		route("20010db8111122223333aaaa", 96, 2),
		route("2001", 16, 2),
		route("", 0, 2),
	};

	return rcu_reader(true, 16, stable, RTE_DIM(stable), churn, RTE_DIM(churn));
}

static int
test_rcu_reader_ip4(void)
{
	const struct route stable[] = {
		route("0a010203", 32, 1),
		route("0a02", 16, 3),
		route("0b", 8, 4),
	};

	/* none of them is longer than a stable route on the probed addresses */
	struct route churn[] = {
		route("0a0102", 24, 2),
		route("0a010200", 25, 2),
		route("0a010280", 25, 2),
		route("0a010202", 32, 2),
		route("0a01", 16, 2),
		route("0a0180", 17, 2),
		route("0a00", 9, 2),
		route("0a0280", 17, 2),
		route("0a03", 16, 2),
		route("0b80", 9, 2),
		route("", 0, 2),
	};
	int ret;

	ret = rcu_reader(false, 8, stable, RTE_DIM(stable), churn, RTE_DIM(churn));
	if (ret != TEST_SUCCESS)
		return ret;

	for (unsigned int i = 0; i < RTE_DIM(churn); i++)
		churn[i].in = false;

	return rcu_reader(false, 16, stable, RTE_DIM(stable), churn, RTE_DIM(churn));
}

/*
 * Deletes that each turn two groups into a skip, more than a chunk of skips:
 * the FIB owns a skip for each group, so that no delete lacks one.
 */
static int
test_del_groups_to_skips(void)
{
	unsigned int n = 2 * PCTRIE_SKIPS_PER_CHUNK, i;
	uint8_t key[KEY_MAX] = {0};
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_g2s", false, 16, 0, DEF_NH),
			    "FIB create failed");

	/*
	 * two /32 that differ in their last byte: one group per pair, below a
	 * group with one branch for their third byte
	 */
	for (i = 0; i < n; i++) {
		key_set_index(key, 10, i);
		key[3] = 0;
		TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 1), "add failed");
		key[3] = 1;
		TEST_ASSERT_SUCCESS(tfib_add(&f, key, 32, 2), "add failed");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 2 * n, 0), "two groups per pair");
	for (i = 0; i < n; i++) {
		key_set_index(key, 10, i);
		key[3] = 1;
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, n), "one skip per route");
	for (i = 0; i < n; i++) {
		key_set_index(key, 10, i);
		key[3] = 0;
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 32), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_expect_empty(&f), "empty");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * With RTE_FIB_F_LOOKUP_NETWORK_ORDER the lookup addresses are in network
 * byte order, the routes still in host byte order.
 */
static int
network_order(uint8_t root_bits)
{
	struct rte_fib_pctrie_conf pconf = { .max_size = POOL_SIZE, .root_bits = root_bits };
	struct rte_fib_conf conf = {
		.type = RTE_FIB_PCTRIE,
		.default_nh = DEF_NH,
		.max_routes = 16,
		.flags = RTE_FIB_F_LOOKUP_NETWORK_ORDER,
		.pctrie = pconf,
	};
	const uint32_t probe[] = {
		RTE_BE32(RTE_IPV4(10, 1, 2, 3)),        /* the /16 */
		RTE_BE32(RTE_IPV4(10, 1, 9, 7)),        /* the /32, in the last group */
		RTE_BE32(RTE_IPV4(10, 1, 9, 130)),      /* the /25, in the last group */
		RTE_BE32(RTE_IPV4(10, 2, 0, 9)),        /* the lone /32 */
		RTE_BE32(RTE_IPV4(11, 0, 0, 1)),        /* no route */
	};
	const uint64_t want[] = { 1, 2, 3, 4, DEF_NH };
	uint32_t ips[BULK_PROBES];
	uint64_t nh[BULK_PROBES];
	struct rte_fib *fib;
	unsigned int i;
	uint64_t one;

	fib = rte_fib_create(__func__, SOCKET_ID_ANY, &conf);
	TEST_ASSERT_NOT_NULL(fib, "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 1, 0, 0), 16, 1), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 1, 9, 7), 32, 2), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 1, 9, 128), 25, 3), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 2, 0, 9), 32, 4), "add failed");
	/* enough addresses for every loop of a bulk lookup */
	for (i = 0; i < RTE_DIM(ips); i++)
		ips[i] = probe[i % RTE_DIM(probe)];
	TEST_ASSERT_SUCCESS(rte_fib_lookup_bulk(fib, ips, nh, RTE_DIM(ips)), "lookup failed");
	for (i = 0; i < RTE_DIM(ips); i++)
		TEST_ASSERT_EQUAL(nh[i], want[i % RTE_DIM(want)],
				  "address %u: next hop %" PRIu64, i, nh[i]);

	/* a single address takes a path of its own */
	for (i = 0; i < RTE_DIM(probe); i++) {
		TEST_ASSERT_SUCCESS(rte_fib_lookup_bulk(fib, &ips[i], &one, 1),
				    "lookup failed");
		TEST_ASSERT_EQUAL(one, want[i], "address %u alone: next hop %" PRIu64,
				  i, one);
	}

	rte_fib_free(fib);

	return TEST_SUCCESS;
}

/* The IPv4 lookups are built for each root size and byte order. */
static int
test_network_order(void)
{
	TEST_ASSERT_SUCCESS(network_order(8), "root 8");
	TEST_ASSERT_SUCCESS(network_order(16), "root 16");
	TEST_ASSERT_SUCCESS(network_order(24), "root 24");

	return TEST_SUCCESS;
}

/* A bulk lookup of any size, shorter and longer than the prefetch distance. */
static int
test_bulk(void)
{
	/* IPv6 walks of every length in one bulk */
	struct route r6[] = {
		route("20010db8111122223333", 80, 1),
		route("20010db8111122223333000000000001", 128, 2),
		route("20010db8", 32, 3),
		route("20010db8aaaa", 48, 4),
		route("3fff", 16, 5),
	};
	struct rte_ipv6_addr a6[BULK_PROBES];
	uint64_t want6[BULK_PROBES];
	uint32_t ip4[BULK_PROBES];
	uint64_t nh[BULK_PROBES + 1];
	unsigned int n, i;
	struct tfib f4, f6;

	TEST_ASSERT_SUCCESS(tfib_create(&f4, "pctrie_bulk4", false, 24, POOL_SIZE,
					DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create(&f6, "pctrie_bulk6", true, 16, POOL_SIZE,
					DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(f4.fib, RTE_IPV4(10, 0, 0, 0), 8, 1), "add");
	for (i = 0; i < RTE_DIM(r6); i++) {
		TEST_ASSERT_SUCCESS(tfib_add_route(&f6, &r6[i]), "add failed");
		r6[i].in = true;
	}

	for (i = 0; i < RTE_DIM(ip4); i++) {
		const struct route *r = &r6[i % RTE_DIM(r6)];

		/* even: in the route, odd: outside */
		ip4[i] = RTE_IPV4(10 + i % 2, i, i, i);

		/* in a route, or just out of it every other round */
		memcpy(a6[i].a, r->key, sizeof(a6[i].a));
		a6[i].a[(r->len - 1) / CHAR_BIT] ^= (i / RTE_DIM(r6)) % 2;
		want6[i] = longest(r6, RTE_DIM(r6), a6[i].a, DEF_NH);
	}

	for (n = 0; n <= RTE_DIM(ip4); n++) {
		memset(nh, GUARD_BYTE, sizeof(nh));
		rte_fib_lookup_bulk(f4.fib, ip4, nh, n);
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(nh[i], i % 2 == 0 ? 1 : DEF_NH,
					  "IPv4 address %u of %u", i, n);
		TEST_ASSERT_EQUAL(nh[n], GUARD_WORD,
				  "IPv4 bulk of %u wrote too far", n);
		memset(nh, GUARD_BYTE, sizeof(nh));
		rte_fib6_lookup_bulk(f6.fib, a6, nh, n);
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(nh[i], want6[i],
					  "IPv6 address %u of %u", i, n);
		TEST_ASSERT_EQUAL(nh[n], GUARD_WORD,
				  "IPv6 bulk of %u wrote too far", n);
	}

	tfib_free(&f4);
	tfib_free(&f6);

	return TEST_SUCCESS;
}

/*
 * Without a configuration, a FIB has no limit of memory and the default
 * root.
 */
static int
test_defaults(void)
{
	const struct route r6 = route("20010db8090320230305202415092026", 128, 2);
	const struct route r4 = route("0a000101", 32, 1);
	struct tfib f4, f6;

	TEST_ASSERT_SUCCESS(tfib_create_conf(&f4, "pctrie_def4", false, NULL, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_conf(&f6, "pctrie_def6", true, NULL, DEF_NH),
			    "FIB6 create failed");
	TEST_ASSERT_EQUAL(((struct pctrie_tbl *)f4.dp)->root_bits, 24, "IPv4 root");
	TEST_ASSERT_EQUAL(((struct pctrie_tbl *)f6.dp)->root_bits, 24, "IPv6 root");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f4, &r4), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, &r6), "add failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f4, r4.key), 1, "IPv4 lookup");
	TEST_ASSERT_EQUAL(tfib_lookup(&f6, r6.key), 2, "IPv6 lookup");
	tfib_free(&f4);
	tfib_free(&f6);

	return TEST_SUCCESS;
}

/*
 * A FIB takes memory chunk by chunk when nodes are needed, and without a
 * limit an add never runs out of nodes. Once the routes are deleted, it only
 * keeps one chunk of each kind of node.
 */
static int
test_pool_grow(void)
{
	unsigned int i, grew = 0;
	uint8_t key[KEY_MAX];
	uint64_t size = 0;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_EQUAL(tfib_size(&f), 0, "memory taken before any node is needed");

	/* lone /128 in distinct root slots, one skip each */
	key_from_hex(key, "20010db8000000000000000000000001");
	for (i = 0; i < GROW_ROUTES; i++) {
		key_set_index(key, 0x20, i);
		TEST_ASSERT_SUCCESS(tfib_add(&f, key, 128, 1), "add %u refused", i);
		TEST_ASSERT(tfib_size(&f) >= size,
			    "%" PRIu64 " bytes taken after %" PRIu64, tfib_size(&f), size);
		grew += tfib_size(&f) > size;
		size = tfib_size(&f);
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, GROW_ROUTES), "after the adds");
	TEST_ASSERT(grew > 10, "the memory grew %u times only", grew);

	/* the deletes of these skips need no skip: at most one chunk per kind spare */
	TEST_ASSERT(size <= 2 * GROW_ROUTES * PCTRIE_SKIP_SIZE +
		    2 * CHUNK_MAX, "%" PRIu64 " bytes taken", size);

	for (i = 0; i < GROW_ROUTES; i++) {
		key_set_index(key, 0x20, i);
		TEST_ASSERT_SUCCESS(tfib_del(&f, key, 128), "delete failed");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "after the deletes");
	TEST_ASSERT(tfib_size(&f) <= 2 * CHUNK_MAX, "%" PRIu64 " bytes kept",
		    tfib_size(&f));
	tfib_free(&f);

	return TEST_SUCCESS;
}

/* Add or delete lone /128 routes, one skip each, in distinct root slots. */
static int
lone_routes(struct tfib *f, unsigned int first, unsigned int n, bool add)
{
	uint8_t key[KEY_MAX];
	unsigned int i;

	key_from_hex(key, "20010db8000000000000000000000001");
	for (i = first; i < first + n; i++) {
		key_set_index(key, 0x20, i);
		if (add)
			TEST_ASSERT_SUCCESS(tfib_add(f, key, 128, 1), "add %u failed", i);
		else
			TEST_ASSERT_SUCCESS(tfib_del(f, key, 128), "delete %u failed", i);
	}

	return TEST_SUCCESS;
}

/*
 * The chunks whose nodes are all free are given back to the system, but one
 * of each kind: a route added and deleted again and again does not take and
 * give back a chunk each time.
 */
static int
test_pool_shrink(void)
{
	uint64_t size, spare;
	unsigned int i;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, GROW_ROUTES, true), "add");
	size = tfib_size(&f);
	TEST_ASSERT(size >= GROW_ROUTES * PCTRIE_SKIP_SIZE,
		    "%" PRIu64 " bytes taken", size);
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, GROW_ROUTES, false), "delete");
	spare = tfib_size(&f);
	TEST_ASSERT(spare <= 2 * CHUNK_MAX, "%" PRIu64 " bytes kept", spare);
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");

	for (i = 0; i < 10; i++) {
		TEST_ASSERT_SUCCESS(lone_routes(&f, 0, 1, true), "add");
		TEST_ASSERT_SUCCESS(lone_routes(&f, 0, 1, false), "delete");
		TEST_ASSERT_EQUAL(tfib_size(&f), spare,
				  "memory taken and given back by one route");
	}

	tfib_free(&f);

	return TEST_SUCCESS;
}

/* Set the key of lone route i, or of the route that makes a group with it. */
static void
pair_key(uint8_t *key, unsigned int i, unsigned int which)
{
	key_from_hex(key, "20010db8000000000000000000000001");
	key_set_index(key, 0x20, i);
	key[2] ^= which * 0x80;
}

/*
 * Routes added and deleted again and again do not make the FIB take and give
 * back a chunk at each update, wherever the counts of nodes stand against the
 * size of a chunk.
 */
static int
test_pool_shrink_flap(void)
{
	unsigned int i, j, step, cyc, changes;
	uint8_t key[KEY_MAX];
	struct tfib f;
	uint64_t size;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, 0, DEF_NH),
			    "FIB create failed");
	for (i = 0; i < 2 * 2000; i++) {
		pair_key(key, i / 2, i % 2);
		TEST_ASSERT_SUCCESS(tfib_add(&f, key, 128, 1), "add failed");
	}

	/* each step adds a pair of routes: a group and two skips more */
	for (step = 0; step < 400; step++) {
		changes = 0;
		size = tfib_size(&f);
		for (cyc = 0; cyc < 10; cyc++) {
			for (j = 0; j < 4; j++) {
				pair_key(key, 3000, j % 2);
				if (j < 2)
					TEST_ASSERT_SUCCESS(tfib_add(&f, key, 128, 2),
							    "add failed");
				else
					TEST_ASSERT_SUCCESS(tfib_del(&f, key, 128),
							    "delete failed");
				changes += tfib_size(&f) != size;
				size = tfib_size(&f);
			}
		}

		TEST_ASSERT(changes <= 2,
			    "step %u: %u chunks taken or given back in 40 updates",
			    step, changes);
		for (j = 0; j < 2; j++) {
			pair_key(key, 4000 + step, j);
			TEST_ASSERT_SUCCESS(tfib_add(&f, key, 128, 3), "add failed");
		}
	}

	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * The nodes waiting for a reader keep their chunk, given back once the reader
 * has reported a quiescent state, at the next update.
 */
static int
test_pool_shrink_rcu(void)
{
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	struct pctrie_audit audit;
	struct tfib f;

	rcu.v = hold_qs;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");

	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, LONE_MAX, true), "add");
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, LONE_MAX, false), "delete");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, LONE_MAX, "%" PRIu64 " nodes waiting",
			  audit.nb_waiting);
	TEST_ASSERT(tfib_size(&f) >= LONE_MAX * PCTRIE_SKIP_SIZE,
		    "chunks of waiting nodes given back");

	/* left: the chunk of the new route, and one empty chunk of each kind */
	hold_stop();
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, 1, true), "add");
	TEST_ASSERT(tfib_size(&f) <= 3 * CHUNK_MAX,
		    "%" PRIu64 " bytes kept after the grace period", tfib_size(&f));
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, 0, "%" PRIu64 " nodes waiting after the grace period",
			  audit.nb_waiting);

	tfib_free(&f);

	return TEST_SUCCESS;
}

/* Add or delete /20 routes, one group each, in distinct root slots. */
static int
group_routes(struct tfib *f, unsigned int first, unsigned int n, bool add)
{
	uint8_t key[KEY_MAX];
	unsigned int i;

	key_from_hex(key, "60001000");
	for (i = first; i < first + n; i++) {
		key_set_index(key, 0x60, i);
		if (add)
			TEST_ASSERT_SUCCESS(tfib_add(f, key, 20, 1), "add %u failed", i);
		else
			TEST_ASSERT_SUCCESS(tfib_del(f, key, 20), "delete %u failed", i);
	}

	return TEST_SUCCESS;
}

/*
 * Routes that leave a FIB of the smallest size one chunk away from its limit:
 * with the 5 groups an add may take, 2 chunks of groups, and with the groups
 * and the 3 skips an add may take, all the skips of a chunk but one.
 */
#define LIMIT_GROUPS    27
#define LIMIT_SKIPS     225

/*
 * An add refused at the limit leaves nothing behind: the adds that follow
 * succeed as on a FIB that was never refused one.
 */
static int
test_pool_limit_refused_add(void)
{
	static const char * const names[] = { "pctrie_refused", "pctrie_twin" };
	struct tfib f[RTE_DIM(names)];
	uint8_t key[KEY_MAX];
	unsigned int i;

	for (i = 0; i < RTE_DIM(f); i++) {
		TEST_ASSERT_SUCCESS(tfib_create(&f[i], names[i], true, 16,
						RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH),
				    "FIB create failed");
		TEST_ASSERT_SUCCESS(group_routes(&f[i], 0, LIMIT_GROUPS, true), "add");
		TEST_ASSERT_SUCCESS(lone_routes(&f[i], 0, LIMIT_SKIPS, true), "add");
	}

	/* a group and a skip more: the chunk of groups fits, not the chunk of skips */
	key_from_hex(key, "4000010110");
	TEST_ASSERT_EQUAL(tfib_add(&f[0], key, 36, 1), -ENOSPC, "add not refused");

	/* the second route takes a chunk of skips */
	for (i = 0; i < RTE_DIM(f); i++) {
		TEST_ASSERT_SUCCESS(lone_routes(&f[i], LIMIT_SKIPS, 2, true),
				    "add after a refused add");
		TEST_ASSERT_SUCCESS(tfib_audit(&f[i], NULL), "audit failed");
	}

	TEST_ASSERT_EQUAL(tfib_size(&f[0]), tfib_size(&f[1]),
			  "%" PRIu64 " bytes after a refused add, %" PRIu64 " without",
			  tfib_size(&f[0]), tfib_size(&f[1]));
	for (i = 0; i < RTE_DIM(f); i++)
		tfib_free(&f[i]);

	return TEST_SUCCESS;
}

/* Routes whose groups a reader makes wait in test_pool_limit_rcu(). */
#define LIMIT_HELD      18

/*
 * At the limit, the chunks left empty by the nodes that waited for a reader
 * are given back before an add is refused.
 */
static int
test_pool_limit_rcu(void)
{
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	/* 3 chunks of groups, and all the skips of a chunk */
	const unsigned int nb_groups = LIMIT_GROUPS + 2;
	const unsigned int nb_skips = LIMIT_SKIPS - 1;
	struct pctrie_audit audit;
	struct tfib f;

	rcu.v = hold_qs;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, RTE_FIB_PCTRIE_MIN_SIZE,
					DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");
	TEST_ASSERT_SUCCESS(group_routes(&f, 0, nb_groups, true), "add");
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, nb_skips, true), "add");

	/* the groups removed wait in their chunks, and leave room for as many skips */
	TEST_ASSERT_SUCCESS(group_routes(&f, nb_groups - LIMIT_HELD, LIMIT_HELD, false),
			    "delete");
	TEST_ASSERT_SUCCESS(lone_routes(&f, nb_skips, LIMIT_HELD, true), "add");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, &audit), "audit failed");
	TEST_ASSERT_EQUAL(audit.nb_waiting, LIMIT_HELD, "%" PRIu64 " nodes waiting",
			  audit.nb_waiting);

	/* one skip more takes a chunk, which fits once two chunks of groups are given back */
	hold_stop();
	TEST_ASSERT_SUCCESS(lone_routes(&f, nb_skips + LIMIT_HELD, 1, true),
			    "add refused with empty chunks");
	TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "audit failed");

	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * A small universe of prefixes, dense around the byte boundaries: few byte
 * values, among which two that differ in their first bit, lengths right
 * before, at and after each boundary, and the default route.
 */
#define UNIVERSE_MAX    512

/* Add the prefix len of key 10.b1.b2...last to the universe of n prefixes. */
static unsigned int
universe_add(struct route *u, unsigned int n, bool v6, uint8_t len,
	     uint8_t b1, uint8_t b2, uint8_t last)
{
	struct route r = { .len = len, .nh = 1 };
	unsigned int i;

	r.key[0] = 10;
	r.key[1] = b1;
	r.key[2] = b2;

	/* IPv6: the last byte, far below the others */
	r.key[v6 ? 15 : 3] = last;
	key_truncate(r.key, len, v6 ? 16 : 4);

	for (i = 0; i < n; i++)
		if (u[i].len == r.len && memcmp(u[i].key, r.key, KEY_MAX) == 0)
			return n;
	if (n < UNIVERSE_MAX)
		u[n++] = r;

	return n;
}

static unsigned int
universe(struct route *u, bool v6)
{
	static const uint8_t lens4[] = { 0, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32 };
	static const uint8_t lens6[] = { 0, 8, 9, 15, 16, 17, 23, 24, 25, 64, 65,
		120, 121, 127, 128 };
	unsigned int nb_lens = v6 ? RTE_DIM(lens6) : RTE_DIM(lens4);
	static const uint8_t bytes[] = { 0x00, 0x01, 0x80, 0xff };
	const uint8_t *lens = v6 ? lens6 : lens4;
	unsigned int n = 0, l, a, b, c;

	for (l = 0; l < nb_lens; l++)
		for (a = 0; a < RTE_DIM(bytes); a++)
			for (b = 0; b < RTE_DIM(bytes); b++)
				for (c = 0; c < RTE_DIM(bytes); c++)
					n = universe_add(u, n, v6, lens[l],
							 bytes[a], bytes[b], bytes[c]);
	return n;
}

/*
 * Every pair of prefixes of the universe, added in both orders and deleted
 * in both orders: the count of the nodes of all the routes is checked
 * against the table after each step.
 */
static int
count_pairs(bool v6)
{
	static struct route u[UNIVERSE_MAX];
	unsigned int n = universe(u, v6), i, j, k;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create_all(&f, __func__, v6, 8, 0, DEF_NH),
			    "FIB create failed");
	for (i = 0; i < n; i++) {
		for (j = 0; j < n; j++) {
			if (i == j)
				continue;

			/* the first route deleted first, then the second one */
			for (k = 0; k < 2; k++) {
				const struct route *gone = &u[k == 0 ? i : j];
				const struct route *left = &u[k == 0 ? j : i];

				TEST_ASSERT_SUCCESS(tfib_add_route(&f, &u[i]), "add");
				TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "%u alone", i);
				TEST_ASSERT_SUCCESS(tfib_add_route(&f, &u[j]), "add");
				TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "%u then %u", i, j);
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, gone), "del");
				TEST_ASSERT_SUCCESS(tfib_audit(&f, NULL), "%u, %u: one left", i, j);
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, left), "del");
				TEST_ASSERT_SUCCESS(tfib_expect_empty(&f), "empty");
			}
		}
	}

	tfib_free(&f);

	return TEST_SUCCESS;
}

static int
test_count_pairs(void)
{
	TEST_ASSERT_SUCCESS(count_pairs(false), "IPv4");
	TEST_ASSERT_SUCCESS(count_pairs(true), "IPv6");
	return TEST_SUCCESS;
}

/*
 * Random sets of up to 6 prefixes of the universe, with two next hops,
 * added and deleted in random orders: the FIB that hides routes counts the
 * nodes of the shadow FIB that writes them all, and both answer the longest
 * match at the bounds of every prefix of the set.
 */
static int
count_sets(bool v6, unsigned int rounds)
{
	static struct route u[UNIVERSE_MAX];
	unsigned int n = universe(u, v6), round, i, k, size, nb_probes;
	uint8_t probes[PREFIX_PROBES][KEY_MAX];
	struct tfib f, shadow;
	struct route set[6];

	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_sets", v6, 8, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_all(&shadow, "pctrie_sets_shadow", v6, 8, 0,
					    DEF_NH), "FIB create failed");
	for (round = 0; round < rounds; round++) {
		size = 2 + rte_rand() % 5;
		for (i = 0; i < size; i++) {
			do {
				set[i] = u[rte_rand() % n];
				for (k = 0; k < i; k++)
					if (set[k].len == set[i].len &&
					    memcmp(set[k].key, set[i].key, KEY_MAX) == 0)
						break;
			} while (k < i);
			set[i].nh = 1 + rte_rand() % 2;
			set[i].in = false;
		}

		for (i = 0; i < 2 * size; i++) {
			struct route *r = &set[i < size ? i : rte_rand() % size];

			if (i >= size && rte_rand() % 2 == 0) {
				/* a next hop change on the way */
				r->nh = 3 - r->nh;
				if (!r->in)
					continue;
			} else if (r->in) {
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, r), "del");
				TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, r), "del");
				r->in = false;
				TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow),
						    "round %u", round);
				continue;
			}

			TEST_ASSERT_SUCCESS(tfib_add_route(&f, r), "add");
			TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, r), "add");
			r->in = true;
			TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "round %u", round);
		}

		for (i = 0; i < size; i++) {
			nb_probes = prefix_probes(&set[i], f.key_len, probes);
			for (k = 0; k < nb_probes; k++)
				TEST_ASSERT_EQUAL(tfib_lookup(&f, probes[k]),
						  longest(set, size, probes[k], DEF_NH),
						  "round %u: wrong next hop", round);
		}

		for (i = 0; i < size; i++) {
			if (!set[i].in)
				continue;

			TEST_ASSERT_SUCCESS(tfib_del_route(&f, &set[i]), "del");
			TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, &set[i]), "del");
			TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "round %u",
					    round);
		}

		TEST_ASSERT_SUCCESS(tfib_expect_empty(&f), "empty");
	}

	tfib_free(&f);
	tfib_free(&shadow);

	return TEST_SUCCESS;
}

static int
test_count_sets(void)
{
	rte_srand(RAND_SEED);
	TEST_ASSERT_SUCCESS(count_sets(false, 30000), "IPv4");
	TEST_ASSERT_SUCCESS(count_sets(true, 30000), "IPv6");
	return TEST_SUCCESS;
}

/* Check that the routes of a set, with their next hops, give these lookups. */
static int
lookups_ok(struct tfib *f, const struct route *set, unsigned int n)
{
	TEST_ASSERT_SUCCESS(tfib_audit(f, NULL), "audit failed");

	return prefix_lookups_ok(f, set, n);
}

/*
 * A route with the next hop of its covering route is not written, and shows
 * again when the covering route changes its next hop or goes.
 */
static int
test_hide(void)
{
	struct route set[] = {
		route("20010db8", 32, 1),                               /* a */
		route("20010db8aaaa", 48, 1),                           /* b, below a */
		route("20010db8aaaabbbb", 64, 1),                       /* c, below b */
		route("20010db8aaaabbbb0000000000000001", 128, 2),      /* d, below c */
	};
	struct route *a = &set[0], *b = &set[1], *c = &set[2], *d = &set[3];
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, 0, DEF_NH),
			    "FIB create failed");
	a->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "a");
	b->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, b), "add b");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "b hidden");
	c->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, c), "add c");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "c hidden");
	d->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, d), "add d");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "d shown below a");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "all in");

	/* b changes: c (same next hop as before) shows, b shows */
	b->nh = 3;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, b), "change b");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "b changed");

	/* b back: hidden again, c too */
	b->nh = 1;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, b), "change b back");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "b and c hidden again");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "b back");

	/* a changes: b shows, c stays hidden below b */
	a->nh = 4;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, a), "change a");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "a changed");

	/* d takes the next hop of c: hidden */
	d->nh = 1;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, d), "change d");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "d hidden");

	/* b goes: c shows below a, d stays hidden below c */
	b->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, b), "del b");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "b deleted");

	/* a goes: c is on its own */
	a->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, a), "del a");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "a deleted");

	/* a comes back with the next hop of c: c hides */
	a->nh = 1;
	a->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "c and d hidden below a");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "a back");

	c->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, c), "del c");
	d->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, d), "del d");
	a->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, a), "del a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/*
 * A route above 300 routes to hide: each next hop change shows a third of
 * them and hides another.
 */
static int
test_hide_many(void)
{
	static struct route set[1 + 300];
	const unsigned int n = RTE_DIM(set) - 1;
	struct route *cover = &set[0];
	struct tfib f, shadow;
	unsigned int i, step;
	char hex[9];

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_all(&shadow, "pctrie_many_shadow", false, 16, 0,
					    DEF_NH), "FIB create failed");

	/* host routes in two root slots: a group for each, a group with one branch per host */
	for (i = 1; i <= n; i++) {
		snprintf(hex, sizeof(hex), "0a%02x%02x01", 1 + i / BYTE_VALUES, i % BYTE_VALUES);
		set[i] = route(hex, 32, 1 + i % 3);
		set[i].in = true;
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &set[i]), "add");
		TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, &set[i]), "add");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f, 2 + n, 0), "hosts alone");

	*cover = route("0a", 8, 0);
	cover->in = true;
	for (step = 0; step < 4; step++) {
		/* added with next hop 1, then changed to 2, 3 and 1 again */
		cover->nh = 1 + step % 3;
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, cover), "step %u", step);
		TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, cover), "step %u", step);
		TEST_ASSERT_SUCCESS(tfib_expect(&f, 2 + n - n / 3, 0),
				    "step %u: a third of the hosts hidden", step);
		TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "step %u", step);
		TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "step %u", step);
	}

	cover->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, cover), "del");
	TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, cover), "del");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 2 + n, 0), "all the hosts shown again");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "cover deleted");
	TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "cover deleted");

	tfib_free(&f);
	tfib_free(&shadow);

	return TEST_SUCCESS;
}

/* Routes no longer than the root take no node: the FIB takes no memory. */
static int
test_short_routes(void)
{
	const struct route r16 = route("0a01", 16, 2);
	const struct route r8 = route("0a", 8, 1);
	uint8_t a[KEY_MAX] = { 10, 1, 2, 3 };
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r8), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r16), "add failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, a), 2, "wrong next hop");
	TEST_ASSERT_EQUAL(tfib_size(&f), 0, "%" PRIu64 " bytes taken for no node",
			  tfib_size(&f));
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r16), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, a), 1, "wrong next hop");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r8), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/* A default route hides the routes of its next hop like any other route. */
static int
test_hide_default(void)
{
	struct route set6[] = {
		route("", 0, 1),                                        /* a */
		route("20010db8", 32, 1),                               /* b */
		route("20010db80001", 48, 2),                           /* c, below b */
		route("20010db8000000000000000000000001", 128, 1),      /* d, below b */
	};
	struct route set4[] = {
		route("", 0, 1),
		route("0a00", 16, 1),
		route("0a000100", 24, 1),
	};
	struct route *a = &set6[0], *b = &set6[1], *c = &set6[2], *d = &set6[3];
	struct tfib f6, f4;
	unsigned int i;

	TEST_ASSERT_SUCCESS(tfib_create(&f6, "pctrie_def6", true, 16, 0, DEF_NH),
			    "FIB create failed");
	a->in = b->in = d->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, b), "add b");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, d), "add d");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 0), "b and d hidden");
	c->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, c), "add c");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "c written");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "all in");

	/* the default next hop changes: b shows, d stays hidden below b */
	a->nh = 2;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, a), "change a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "b shown");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "a changed");

	/* and back: b hides again */
	a->nh = 1;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, a), "change a back");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "b hidden again");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "a back");

	/* the default route goes: b shows, below nothing */
	a->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f6, a), "del a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "b shown");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "a deleted");

	/* it comes back: b hides */
	a->in = true;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "b hidden");

	/* b goes: d is below the default route, still hidden, c still written */
	b->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f6, b), "del b");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "d hidden below a");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "b deleted");
	for (i = 0; i < RTE_DIM(set6); i++) {
		if (!set6[i].in)
			continue;

		set6[i].in = false;
		TEST_ASSERT_SUCCESS(tfib_del_route(&f6, &set6[i]), "del");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 0), "empty");
	tfib_free(&f6);

	TEST_ASSERT_SUCCESS(tfib_create(&f4, "pctrie_def4", false, 8, 0, DEF_NH),
			    "FIB create failed");
	for (i = 0; i < RTE_DIM(set4); i++) {
		set4[i].in = true;
		TEST_ASSERT_SUCCESS(tfib_add_route(&f4, &set4[i]), "add");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 0, 0), "IPv4 /16 and /24 hidden");

	/* the /16 shows, the /24 stays hidden below it */
	set4[0].nh = 2;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f4, &set4[0]), "change 0/0");
	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 1, 0), "IPv4 /16 shown");
	TEST_ASSERT_SUCCESS(lookups_ok(&f4, set4, RTE_DIM(set4)), "IPv4 changed");
	set4[0].in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f4, &set4[0]), "del 0/0");
	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 1, 0), "IPv4 /16 still shown");
	TEST_ASSERT_SUCCESS(lookups_ok(&f4, set4, RTE_DIM(set4)), "IPv4 deleted");
	for (i = 1; i < RTE_DIM(set4); i++) {
		set4[i].in = false;
		TEST_ASSERT_SUCCESS(tfib_del_route(&f4, &set4[i]), "del");
	}

	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 0, 0), "IPv4 empty");
	tfib_free(&f4);

	return TEST_SUCCESS;
}

/*
 * A FIB with other routes, then full of the nodes owned for hidden routes:
 * showing them all, by a next hop change or a delete of their covering route,
 * still succeeds, and the other routes keep their next hop.
 */
static int
hidden_routes(struct tfib *f, unsigned int n, bool add, unsigned int *added)
{
	uint8_t key[KEY_MAX];
	unsigned int i;
	int ret;

	key_from_hex(key, "20010db8000000000000000000000001");
	for (i = 0; i < n; i++) {
		key[4] = i >> 8;
		key[5] = i;
		if (add) {
			ret = tfib_add(f, key, 128, 1);
			if (ret == -ENOSPC && added != NULL)
				break;

			TEST_ASSERT_SUCCESS(ret, "add %u failed", i);
		} else {
			TEST_ASSERT_SUCCESS(tfib_del(f, key, 128), "delete %u failed", i);
		}
	}

	if (added != NULL)
		*added = i;

	return TEST_SUCCESS;
}

static int
hidden_probe(struct tfib *f, unsigned int n, uint64_t expect)
{
	uint8_t key[KEY_MAX];
	unsigned int i;

	key_from_hex(key, "20010db8000000000000000000000001");
	for (i = 0; i < n; i++) {
		key[4] = i >> 8;
		key[5] = i;
		TEST_ASSERT_EQUAL(tfib_lookup(f, key), expect, "route %u", i);
	}

	return TEST_SUCCESS;
}

#define HIDE_OTHERS     128

/* Set the key of the i-th other route, 3001:i::1/128, of next hop 5. */
static void
other_key(uint8_t *key, unsigned int i)
{
	key_from_hex(key, "30010000000000000000000000000001");
	key[2] = i >> 8;
	key[3] = i;
}

static int
others_probe(struct tfib *f)
{
	uint8_t key[KEY_MAX];
	unsigned int i;

	for (i = 0; i < HIDE_OTHERS; i++) {
		other_key(key, i);
		TEST_ASSERT_EQUAL(tfib_lookup(f, key), 5, "other route %u", i);
	}

	return TEST_SUCCESS;
}

/* Check that the table holds the nodes it had before the hidden routes. */
static int
hide_expect(struct tfib *f, const struct pctrie_audit *before)
{
	struct pctrie_audit audit;

	TEST_ASSERT_SUCCESS(tfib_audit(f, &audit), "audit failed");
	TEST_ASSERT(audit.nb_groups == before->nb_groups && audit.nb_skips == before->nb_skips,
		    "%" PRIu64 " groups and %" PRIu64 " skips instead of %" PRIu64 " and %"
		    PRIu64, audit.nb_groups, audit.nb_skips, before->nb_groups, before->nb_skips);

	return TEST_SUCCESS;
}

static int
hide_full_pool(const struct route *cover)
{
	struct pctrie_audit before;
	uint8_t key[KEY_MAX];
	unsigned int n, i;
	struct tfib a;

	TEST_ASSERT_SUCCESS(tfib_create(&a, "pctrie_hfull", true, 16,
					4 * CHUNK_MAX / PCTRIE_BYTES_PER_KB, DEF_NH),
			    "FIB create failed");

	/* the other routes, then hidden /128 below cover until the FIB refuses */
	TEST_ASSERT_SUCCESS(tfib_add_route(&a, cover), "add");
	for (i = 0; i < HIDE_OTHERS; i++) {
		other_key(key, i);
		TEST_ASSERT_SUCCESS(tfib_add(&a, key, 128, 5), "add of other route %u", i);
	}

	TEST_ASSERT_SUCCESS(tfib_audit(&a, &before), "audit failed");
	TEST_ASSERT_SUCCESS(hidden_routes(&a, 100000, true, &n), "fill");
	TEST_ASSERT(n > 100 && n < 100000, "%u hidden routes", n);
	TEST_ASSERT_SUCCESS(hide_expect(&a, &before), "hidden routes written");

	/* cover changes next hop: all its routes show */
	TEST_ASSERT_SUCCESS(tfib_add(&a, cover->key, cover->len, 2), "change refused");
	TEST_ASSERT_SUCCESS(hidden_probe(&a, n, 1), "shown");
	TEST_ASSERT_SUCCESS(others_probe(&a), "shown");
	TEST_ASSERT_SUCCESS(tfib_audit(&a, NULL), "audit failed");

	/* back: hidden again */
	TEST_ASSERT_SUCCESS(tfib_add(&a, cover->key, cover->len, 1), "change refused");
	TEST_ASSERT_SUCCESS(hide_expect(&a, &before), "hidden again");
	TEST_ASSERT_SUCCESS(hidden_probe(&a, n, 1), "hidden");
	TEST_ASSERT_SUCCESS(others_probe(&a), "hidden");

	/* cover goes: all its routes show */
	TEST_ASSERT_SUCCESS(tfib_del(&a, cover->key, cover->len), "delete refused");
	TEST_ASSERT_SUCCESS(hidden_probe(&a, n, 1), "shown");
	TEST_ASSERT_SUCCESS(others_probe(&a), "cover gone");
	TEST_ASSERT_SUCCESS(tfib_audit(&a, NULL), "audit failed");

	TEST_ASSERT_SUCCESS(hidden_routes(&a, n, false, NULL), "delete");
	tfib_free(&a);

	return TEST_SUCCESS;
}

static int
test_hide_full_pool(void)
{
	const struct route cover32 = route("20010db8", 32, 1);
	const struct route cover0 = route("", 0, 1);

	TEST_ASSERT_SUCCESS(hide_full_pool(&cover32), "below a /32");
	TEST_ASSERT_SUCCESS(hide_full_pool(&cover0), "below the default route");

	return TEST_SUCCESS;
}

/*
 * A reader looks up routes whose covering routes change their next hops, go
 * and come back: they are shown and hidden under its feet, and the reader
 * must always find their next hops. It looks them up in one bulk, whose walks
 * end at different depths.
 */
static int
test_hide_reader(void)
{
	const struct route stable[] = {
		/* shown or hidden as the covers change */
		route("20010db8111122223333", 80, 1),
		route("20010db81111aaaa", 64, 1),

		/* always shown, deep below the /80 */
		route("20010db8111122223333000000000001", 128, 4),

		/* in the root */
		route("3fff", 16, 3),
	};
	struct route covers[] = {
		route("20010db81111", 48, 1),
		route("20010db811112222", 64, 1),
		route("20010db8", 32, 1),
	};
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	unsigned int i;
	int ret = 0;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}

	reader_qs = qs_create();
	TEST_ASSERT_NOT_NULL(reader_qs, "no memory");
	rcu.v = reader_qs;
	TEST_ASSERT_SUCCESS(tfib_create(&reader_fib, __func__, true, 16, 0, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(reader_fib.fib, &rcu),
			    "RCU add failed");
	for (i = 0; i < RTE_DIM(stable); i++)
		TEST_ASSERT_SUCCESS(tfib_add_route(&reader_fib, &stable[i]),
				    "add failed");

	reader_set_probes(stable, RTE_DIM(stable));
	TEST_ASSERT_SUCCESS(reader_start(worker), "reader not started");

	rte_srand(RAND_SEED);
	for (i = 0; i < READER_UPDATES && ret == 0; i++) {
		struct route *r = &covers[rte_rand() % RTE_DIM(covers)];

		if (!r->in) {
			r->nh = 1 + rte_rand() % 2;
			ret = tfib_add_route(&reader_fib, r);
			r->in = true;
		} else if (rte_rand() % 2 == 0) {
			r->nh = 3 - r->nh;
			ret = tfib_add_route(&reader_fib, r);
		} else {
			ret = tfib_del_route(&reader_fib, r);
			r->in = false;
		}
	}

	TEST_ASSERT_SUCCESS(reader_finish(worker), "the reader failed");
	TEST_ASSERT_SUCCESS(ret, "update failed: %d", ret);
	TEST_ASSERT_SUCCESS(tfib_audit(&reader_fib, NULL), "audit failed");
	tfib_free(&reader_fib);
	rte_free(reader_qs);

	return TEST_SUCCESS;
}

static struct unit_test_suite fib_pctrie_tests = {
	.suite_name = "fib pctrie autotest",
	.setup = NULL,
	.teardown = NULL,
	.unit_test_cases = {
		TEST_CASE(test_invalid),
		TEST_CASE(test_single_route),
		TEST_CASE(test_skip_split),
		TEST_CASE(test_short_chains),
		TEST_CASE(test_wide_skip),
		TEST_CASE(test_siblings),
		TEST_CASE(test_next_hop_change),
		TEST_CASE(test_network_order),
		TEST_CASE(test_bulk),
		TEST_CASE(test_rib_full),
		TEST_CASE(test_full_pool),
		TEST_CASE(test_full_pool_groups),
		TEST_CASE(test_del_groups_to_skips),
		TEST_CASE_ST(hold_setup_online, hold_teardown, test_rcu),
		TEST_CASE_ST(hold_setup, hold_teardown, test_rcu_sync),
		TEST_CASE_ST(hold_setup_online, hold_teardown, test_rcu_pool_exhausted),
		TEST_CASE_ST(hold_setup_online, hold_teardown, test_rcu_short_delete),
		TEST_CASE_ST(hold_setup_online, hold_teardown, test_rcu_short_wide),
		TEST_CASE(test_rcu_reader),
		TEST_CASE(test_rcu_reader_ip4),
		TEST_CASE(test_defaults),
		TEST_CASE(test_pool_grow),
		TEST_CASE(test_pool_shrink),
		TEST_CASE(test_pool_shrink_flap),
		TEST_CASE_ST(hold_setup_online, hold_teardown, test_pool_shrink_rcu),
		TEST_CASE(test_pool_limit_refused_add),
		TEST_CASE_ST(hold_setup_online, hold_teardown, test_pool_limit_rcu),
		TEST_CASE(test_hide),
		TEST_CASE(test_hide_default),
		TEST_CASE(test_short_routes),
		TEST_CASE(test_hide_many),
		TEST_CASE(test_hide_full_pool),
		TEST_CASE(test_hide_reader),
		TEST_CASE(test_cross_check),
		TEST_CASE(test_random_quick),
		TEST_CASES_END()
	}
};

static int
test_fib_pctrie(void)
{
	return unit_test_suite_runner(&fib_pctrie_tests);
}

/* The cases that take seconds: exhaustive and long random runs. */
static struct unit_test_suite fib_pctrie_stress_tests = {
	.suite_name = "fib pctrie stress autotest",
	.setup = NULL,
	.teardown = NULL,
	.unit_test_cases = {
		TEST_CASE(test_single_route_root24),
		TEST_CASE(test_siblings_root24),
		TEST_CASE(test_count_pairs),
		TEST_CASE(test_count_sets),
		TEST_CASE(test_order_independence),
		TEST_CASE(test_random_ipv4),
		TEST_CASE(test_random_ipv6),
		TEST_CASES_END()
	}
};

static int
test_fib_pctrie_stress(void)
{
	return unit_test_suite_runner(&fib_pctrie_stress_tests);
}

REGISTER_FAST_TEST(fib_pctrie_autotest, NOHUGE_OK, ASAN_OK, test_fib_pctrie);
REGISTER_STRESS_TEST(fib_pctrie_stress_autotest, test_fib_pctrie_stress);
