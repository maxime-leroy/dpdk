/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#define ALLOW_INTERNAL_API

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_errno.h>
#include <rte_fib.h>
#include <rte_fib6.h>
#include <rte_fib_pctrie.h>
#include <rte_fib_pool.h>
#include <rte_ip.h>
#include <rte_cycles.h>
#include <rte_ip6.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_pause.h>
#include <rte_rcu_qsbr.h>
#include <rte_stdatomic.h>

#include "pctrie.h"
#include "test.h"

#define KEY_MAX		RTE_IPV6_ADDR_SIZE
#define DEF_NH		7
#define MAX_ROUTES	512
#define POOL_SIZE	(64 * 1024 * 1024)

/* A FIB of either family behind one set of helpers. */
struct tfib {
	bool v6;
	unsigned int key_len;
	void *fib;
	void *dp;
};

struct route {
	uint8_t k[KEY_MAX];
	uint8_t len;
	bool in;
	uint64_t nh;
};

static uint64_t rng;

static uint64_t
rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

/* Address bytes from hexadecimal digits, the rest is zero. */
static void
key(uint8_t *k, const char *hex)
{
	unsigned int i, v;

	memset(k, 0, KEY_MAX);
	for (i = 0; i < KEY_MAX && hex[2 * i] != '\0'; i++) {
		if (sscanf(hex + 2 * i, "%2x", &v) != 1)
			break;
		k[i] = v;
	}
}

static struct route
route(const char *hex, uint8_t len, uint64_t nh)
{
	struct route r = { .len = len, .nh = nh };

	key(r.k, hex);
	return r;
}

static uint32_t
to_ip4(const uint8_t *k)
{
	uint32_t be;

	memcpy(&be, k, sizeof(be));
	return rte_be_to_cpu_32(be);
}

static int
tfib_create_conf(struct tfib *f, const char *name, bool v6,
		 const struct rte_fib_pctrie_conf *pconf, uint64_t def_nh)
{
	f->v6 = v6;
	f->key_len = v6 ? 16 : 4;
	if (!v6) {
		struct rte_fib_conf conf = {
			.type = RTE_FIB_PCTRIE,
			.default_nh = def_nh,
			.max_routes = 1 << 16,
			.pctrie.conf = pconf,
		};

		f->fib = rte_fib_create(name, SOCKET_ID_ANY, &conf);
		f->dp = rte_fib_get_dp(f->fib);
	} else {
		struct rte_fib6_conf conf = {
			.type = RTE_FIB6_PCTRIE,
			.default_nh = def_nh,
			.max_routes = 1 << 16,
			.pctrie.conf = pconf,
		};

		f->fib = rte_fib6_create(name, SOCKET_ID_ANY, &conf);
		f->dp = rte_fib6_get_dp(f->fib);
	}
	return f->fib != NULL ? 0 : -rte_errno;
}

/* A FIB with a pool of its own. */
static int
tfib_create(struct tfib *f, const char *name, bool v6, uint8_t root_bits,
	    size_t max_size, uint64_t def_nh)
{
	struct rte_fib_pctrie_conf pconf = {
		.max_size = max_size,
		.root_bits = root_bits,
	};

	return tfib_create_conf(f, name, v6, &pconf, def_nh);
}

/* A FIB on a shared pool. */
static int
tfib_create_shared(struct tfib *f, const char *name, bool v6, uint8_t root_bits,
		   struct rte_fib_pool *pool)
{
	struct rte_fib_pctrie_conf pconf = {
		.root_bits = root_bits,
		.pool = pool,
	};

	return tfib_create_conf(f, name, v6, &pconf, DEF_NH);
}

static void
tfib_free(struct tfib *f)
{
	if (!f->v6)
		rte_fib_free(f->fib);
	else
		rte_fib6_free(f->fib);
}

static int
tfib_add(struct tfib *f, const uint8_t *k, uint8_t len, uint64_t nh)
{
	struct rte_ipv6_addr a;

	if (!f->v6)
		return rte_fib_add(f->fib, to_ip4(k), len, nh);
	memcpy(a.a, k, sizeof(a.a));
	return rte_fib6_add(f->fib, &a, len, nh);
}

static int
tfib_del(struct tfib *f, const uint8_t *k, uint8_t len)
{
	struct rte_ipv6_addr a;

	if (!f->v6)
		return rte_fib_delete(f->fib, to_ip4(k), len);
	memcpy(a.a, k, sizeof(a.a));
	return rte_fib6_delete(f->fib, &a, len);
}

static uint64_t
tfib_lookup(struct tfib *f, const uint8_t *k)
{
	struct rte_ipv6_addr a;
	uint64_t nh = UINT64_MAX;
	uint32_t ip;

	if (!f->v6) {
		ip = to_ip4(k);
		rte_fib_lookup_bulk(f->fib, &ip, &nh, 1);
	} else {
		memcpy(a.a, k, sizeof(a.a));
		rte_fib6_lookup_bulk(f->fib, &a, &nh, 1);
	}
	return nh;
}

static int
tfib_add_route(struct tfib *f, const struct route *r)
{
	return tfib_add(f, r->k, r->len, r->nh);
}

static int
tfib_del_route(struct tfib *f, const struct route *r)
{
	return tfib_del(f, r->k, r->len);
}

/* The table has its canonical shape and holds that many nodes. */
static int
tfib_expect(struct tfib *f, uint64_t groups, uint64_t skips)
{
	struct pctrie_check c;

	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f->dp, &c), "table check failed");
	TEST_ASSERT_EQUAL(c.groups, groups, "%" PRIu64 " groups, expected %" PRIu64,
		c.groups, groups);
	TEST_ASSERT_EQUAL(c.skips, skips, "%" PRIu64 " skips, expected %" PRIu64,
		c.skips, skips);
	return TEST_SUCCESS;
}

/* The table has its canonical shape: return its digest. */
static int
tfib_digest(struct tfib *f, uint64_t *digest)
{
	struct pctrie_check c;

	*digest = 0;
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f->dp, &c), "table check failed");
	*digest = c.digest;
	return TEST_SUCCESS;
}

/* Write every route, even the ones with the next hop of their covering route. */
static void
tfib_write_all(struct tfib *f)
{
	rte_fib_pctrie_write_all(f->dp);
}

/*
 * A FIB counts, for all its routes, the nodes that a shadow FIB holding the
 * same routes and writing them all has in its table. The check of the shadow
 * itself compares its count with its table.
 */
static int
tfib_match_shadow(struct tfib *f, struct tfib *shadow)
{
	struct pctrie_check c, s;

	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f->dp, &c), "check failed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(shadow->dp, &s), "shadow check failed");
	TEST_ASSERT(c.all_groups == s.groups && c.all_skips == s.skips,
		"%" PRIu64 " groups and %" PRIu64 " skips counted for all the routes, "
		"%" PRIu64 " and %" PRIu64 " in the shadow table",
		c.all_groups, c.all_skips, s.groups, s.skips);
	return TEST_SUCCESS;
}

static bool
covers(const struct route *r, const uint8_t *a)
{
	unsigned int full = r->len / 8, rem = r->len % 8;

	if (memcmp(r->k, a, full) != 0)
		return false;
	return rem == 0 || ((a[full] ^ r->k[full]) & (0xff << (8 - rem) & 0xff)) == 0;
}

/* Next hop of the longest route of the set that covers a. */
static uint64_t
longest(const struct route *routes, unsigned int n, const uint8_t *a,
	uint64_t def_nh)
{
	uint64_t nh = def_nh;
	int len = -1;
	unsigned int i;

	for (i = 0; i < n; i++) {
		const struct route *r = &routes[i];

		if (r->in && r->len > len && covers(r, a)) {
			len = r->len;
			nh = r->nh;
		}
	}
	return nh;
}

/* First and last address of a prefix. */
static void
prefix_range(const struct route *r, unsigned int key_len, uint8_t *first,
	     uint8_t *last)
{
	unsigned int bit;

	memset(first, 0, KEY_MAX);
	memset(last, 0, KEY_MAX);
	memcpy(first, r->k, key_len);
	memcpy(last, r->k, key_len);
	for (bit = r->len; bit < 8 * key_len; bit++) {
		first[bit / 8] &= ~(0x80 >> (bit % 8));
		last[bit / 8] |= 0x80 >> (bit % 8);
	}
}

/* Add delta (1 or -1) to an address; false when it wraps around. */
static bool
key_step(uint8_t *k, unsigned int key_len, int delta)
{
	int i;

	for (i = key_len - 1; i >= 0; i--) {
		k[i] += delta;
		if (k[i] != (delta > 0 ? 0x00 : 0xff))
			return true;
	}
	return false;
}

static int
test_invalid(void)
{
	struct rte_fib_pctrie_conf pconf = { .max_size = POOL_SIZE };
	struct rte_fib_conf conf = {
		.type = RTE_FIB_PCTRIE,
		.max_routes = 16,
		.pctrie.conf = &pconf,
	};
	struct rte_fib_rcu_config rcu = { .v = NULL };
	uint8_t k[KEY_MAX] = {10};
	struct tfib f;

	pconf.max_size = RTE_FIB_PCTRIE_MIN_SIZE - 1;
	TEST_ASSERT_NULL(rte_fib_create(__func__, SOCKET_ID_ANY, &conf),
		"FIB created with too small a pool");
	pconf.max_size = POOL_SIZE;
	pconf.flags = 1;
	TEST_ASSERT_NULL(rte_fib_create(__func__, SOCKET_ID_ANY, &conf),
		"FIB created with an unknown flag");
	pconf.flags = 0;
	pconf.root_bits = 12;
	TEST_ASSERT_NULL(rte_fib_create(__func__, SOCKET_ID_ANY, &conf),
		"FIB created with a root of 12 bits");
	pconf.root_bits = 32;
	TEST_ASSERT_NULL(rte_fib_create(__func__, SOCKET_ID_ANY, &conf),
		"FIB created with a root of 32 bits");
	pconf.root_bits = 0;
	conf.default_nh = PCTRIE_MAX_NH + 1;
	TEST_ASSERT_NULL(rte_fib_create(__func__, SOCKET_ID_ANY, &conf),
		"FIB created with too large a default next hop");

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 0, POOL_SIZE, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_EQUAL(tfib_add(&f, k, 8, PCTRIE_MAX_NH + 1), -EINVAL,
		"next hop too large accepted");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, k), DEF_NH, "refused route is visible");
	TEST_ASSERT_SUCCESS(tfib_add(&f, k, 8, PCTRIE_MAX_NH),
		"largest next hop refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, k), PCTRIE_MAX_NH, "largest next hop");
	TEST_ASSERT_SUCCESS(tfib_add(&f, k, 8, PCTRIE_MAX_NH),
		"same route and next hop refused");
	TEST_ASSERT_EQUAL(tfib_del(&f, k, 9), -ENOENT, "absent route deleted");
	TEST_ASSERT_EQUAL(tfib_del(&f, k, 32), -ENOENT, "absent route deleted");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, k), PCTRIE_MAX_NH, "route lost");

	TEST_ASSERT_EQUAL(rte_fib_select_lookup(f.fib,
		RTE_FIB_LOOKUP_DIR24_8_SCALAR_MACRO), -EINVAL,
		"DIR24_8 lookup selected");
	TEST_ASSERT_SUCCESS(rte_fib_select_lookup(f.fib, RTE_FIB_LOOKUP_DEFAULT),
		"default lookup refused");
	TEST_ASSERT_EQUAL(rte_fib_rcu_qsbr_add(f.fib, &rcu), -EINVAL,
		"RCU added without a QS variable");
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
	struct tfib f;
	unsigned int i;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, v6, root_bits, POOL_SIZE,
		DEF_NH), "FIB create failed");
	for (i = 0; i < RTE_DIM(lens); i++) {
		unsigned int len = lens[i];
		bool below_root = len > root_bits;

		if (len > key_bits)
			continue;

		r = route("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", len, 1);
		prefix_range(&r, f.key_len, first, last);
		memcpy(r.k, first, KEY_MAX);

		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r), "add /%u failed", len);
		TEST_ASSERT_SUCCESS(tfib_expect(&f, below_root && len % 8 != 0,
			below_root && len / 8 > root_bits / 8), "nodes of a /%u", len);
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

	TEST_ASSERT_SUCCESS(tfib_digest(f, &start), "table before");
	TEST_ASSERT_SUCCESS(tfib_add_route(f, a), "add a");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &only_a), "a alone");
	TEST_ASSERT_SUCCESS(tfib_del_route(f, a), "delete a");
	TEST_ASSERT_SUCCESS(tfib_add_route(f, b), "add b");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &only_b), "b alone");

	TEST_ASSERT_SUCCESS(tfib_add_route(f, a), "add a after b");
	TEST_ASSERT_SUCCESS(tfib_expect(f, groups, skips), "a and b");
	TEST_ASSERT_SUCCESS(tfib_digest(f, &both), "a and b");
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
	const struct route base = route("20010db8111122223333", 80, 1);
	const struct {
		struct route r;
		uint64_t groups, skips;
		const char *what;
	} cases[] = {
		{ route("20010db81111", 48, 2), 0, 2,
			"ends between two skipped bytes" },
		{ route("20010db81110", 44, 2), 1, 2,
			"ends inside a skipped byte and covers the skip" },
		{ route("20010db811f0", 44, 2), 1, 2,
			"ends inside a skipped byte, beside the skip" },
		{ route("20010db8111122223330", 76, 2), 1, 1,
			"ends inside the last skipped byte and covers the skip" },
		{ route("20010db81111222233f0", 76, 2), 1, 1,
			"ends inside the last skipped byte, beside the skip" },
		{ route("20010c", 22, 2), 1, 1,
			"ends inside the first skipped byte and covers the skip" },
		{ route("2001f0", 22, 2), 1, 1,
			"ends inside the first skipped byte, beside the skip" },
		{ route("20010db811112299", 64, 2), 1, 2,
			"differs in a skipped byte and ends right after it" },
		{ route("20010db811112299000000000001", 112, 2), 1, 3,
			"differs in a skipped byte and goes further" },
		{ route("2001ff", 24, 2), 1, 1,
			"differs in the first skipped byte" },
		{ route("20010db8111122223344", 80, 2), 1, 1,
			"differs in the last skipped byte" },
		{ route("20010db8111122223333aaaa", 96, 2), 0, 2,
			"goes further than the skip" },
		{ route("20010db8111122223333aaa0", 92, 2), 1, 2,
			"goes further than the skip and ends inside a byte" },
		{ route("2001", 16, 2), 0, 1,
			"ends on the root slot of the skip" },
	};
	struct tfib f;
	unsigned int i;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &base), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 1), "one skip");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &base), "delete failed");
	for (i = 0; i < RTE_DIM(cases); i++)
		TEST_ASSERT_SUCCESS(route_pair(&f, &base, &cases[i].r,
			cases[i].groups, cases[i].skips),
			"second route %s", cases[i].what);
	tfib_free(&f);
	return TEST_SUCCESS;
}

/*
 * Routes that differ in the first bit of a byte share one group, the case a
 * per-route count of nodes gets wrong when it only looks at the parent.
 */
static int
siblings(uint8_t root_bits)
{
	/* right below a root of 24 bits, the group needs no skip above it */
	const uint64_t skips = root_bits == 24 ? 0 : 1;
	const struct route l48 = route("20010db8aa00", 48, 1);
	const struct route r48 = route("20010db8aa80", 48, 2);
	const struct route p40 = route("20010db8aa", 40, 3);
	const struct route l32 = route("20010d00", 32, 1);
	const struct route r32 = route("20010d80", 32, 2);
	const struct route l4 = route("0a000100", 32, 1);
	const struct route r4 = route("0a000180", 32, 2);
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, root_bits, POOL_SIZE, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l48, &r48, 1, 1), "two /48 under a /40");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l32, &r32, 1, skips), "two /32 under a /24");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &p40), "add failed");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l48, &r48, 1, 1),
		"two /48 under a /40 route");
	tfib_free(&f);

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, root_bits, POOL_SIZE, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(route_pair(&f, &l4, &r4, 1, skips), "two IPv4 /32 in a /24");
	tfib_free(&f);
	return TEST_SUCCESS;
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

/* A dense set of prefixes: few byte values, half of the lengths on a byte. */
static unsigned int
gen_routes(struct route *routes, unsigned int n, unsigned int key_len)
{
	static const uint8_t alphabet[] = { 0, 1, 2, 128, 255 };
	unsigned int i, j, b;

	memset(routes, 0, n * sizeof(*routes));
	for (i = 0; i < n; i++) {
		struct route *r = &routes[i];

		r->len = rnd() % 100 < 45 ? 8 * (1 + rnd() % key_len) :
			rnd() % (8 * key_len + 1);
		r->nh = 1 + rnd() % 3;
		for (b = 0; b < key_len; b++)
			r->k[b] = alphabet[rnd() % RTE_DIM(alphabet)];
		for (b = r->len; b < 8 * key_len; b++)
			r->k[b / 8] &= ~(0x80 >> (b % 8));
		for (j = 0; j < i; j++) {
			if (routes[j].len == r->len &&
					memcmp(routes[j].k, r->k, KEY_MAX) == 0) {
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
	uint64_t ref, d;
	struct tfib a, b;
	unsigned int i, j;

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
		struct route *r = &routes[rnd() % n];

		if (!r->in) {
			TEST_ASSERT_SUCCESS(tfib_add(&b, r->k, r->len, r->nh + 10),
				"add failed");
			r->in = true;
		} else if (rnd() % 2 == 0) {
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
	rng = 88172645463325252ULL;
	TEST_ASSERT_SUCCESS(order_independence(false, 8, 300), "IPv4, root 8");
	TEST_ASSERT_SUCCESS(order_independence(false, 16, 300), "IPv4, root 16");
	TEST_ASSERT_SUCCESS(order_independence(true, 8, 300), "IPv6, root 8");
	TEST_ASSERT_SUCCESS(order_independence(true, 16, 300), "IPv6, root 16");
	return TEST_SUCCESS;
}

/*
 * Random adds, deletes and next hop changes. Every lookup returns the longest
 * match found by brute force, the table keeps its canonical shape, and no
 * node is left once every route is deleted.
 */
static int
random_ops(bool v6, uint8_t root_bits, unsigned int n, unsigned int ops,
	   unsigned int check_every)
{
	static const uint8_t alphabet[] = { 0, 1, 2, 128, 255 };
	static struct route routes[MAX_ROUTES];
	uint8_t a[KEY_MAX];
	unsigned int i, op, probe, b;
	struct tfib f, shadow;

	gen_routes(routes, n, v6 ? 16 : 4);
	/* private pools with no limit: they grow during the operations */
	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_random", v6, root_bits, 0,
		DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create(&shadow, "pctrie_shadow", v6, root_bits, 0,
		DEF_NH), "FIB create failed");
	tfib_write_all(&shadow);

	for (op = 0; op < ops; op++) {
		struct route *r = &routes[rnd() % n];

		if (!r->in || rnd() % 3 == 0) {
			/* few next hops: many routes have the one above them */
			r->nh = 1 + rnd() % 3;
			TEST_ASSERT_SUCCESS(tfib_add_route(&f, r), "add failed");
			TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, r), "add failed");
			r->in = true;
		} else {
			TEST_ASSERT_SUCCESS(tfib_del_route(&f, r), "delete failed");
			TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, r), "delete failed");
			r->in = false;
		}
		if (op % check_every == 0)
			TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow),
				"after %u operations", op);
		for (probe = 0; probe < 16; probe++) {
			memset(a, 0, sizeof(a));
			if (probe < 6) {
				/* next to a route */
				memcpy(a, routes[rnd() % n].k, f.key_len);
				a[f.key_len - 1] ^= rnd() & 1;
			} else {
				for (b = 0; b < f.key_len; b++)
					a[b] = alphabet[rnd() % RTE_DIM(alphabet)];
			}
			TEST_ASSERT_EQUAL(tfib_lookup(&f, a),
				longest(routes, n, a, DEF_NH),
				"lookup differs from the longest match");
			TEST_ASSERT_EQUAL(tfib_lookup(&shadow, a),
				longest(routes, n, a, DEF_NH),
				"shadow lookup differs from the longest match");
		}
	}

	for (i = 0; i < n; i++) {
		if (!routes[i].in)
			continue;
		TEST_ASSERT_SUCCESS(tfib_del_route(&f, &routes[i]), "delete failed");
		TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, &routes[i]), "delete failed");
		routes[i].in = false;
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "nodes left in an empty table");
	TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "empty");
	TEST_ASSERT_SUCCESS(tfib_expect(&shadow, 0, 0), "nodes left in the shadow");
	tfib_free(&f);
	tfib_free(&shadow);
	return TEST_SUCCESS;
}

static int
test_random_ipv4(void)
{
	rng = 88172645463325252ULL;
	TEST_ASSERT_SUCCESS(random_ops(false, 8, 400, 20000, 1), "root 8");
	TEST_ASSERT_SUCCESS(random_ops(false, 16, 400, 20000, 10), "root 16");
	TEST_ASSERT_SUCCESS(random_ops(false, 24, 200, 6000, 1000), "root 24");
	return TEST_SUCCESS;
}

static int
test_random_ipv6(void)
{
	rng = 88172645463325252ULL;
	TEST_ASSERT_SUCCESS(random_ops(true, 8, 300, 10000, 1), "root 8");
	TEST_ASSERT_SUCCESS(random_ops(true, 16, 400, 20000, 10), "root 16");
	TEST_ASSERT_SUCCESS(random_ops(true, 24, 200, 6000, 1000), "root 24");
	return TEST_SUCCESS;
}

/* A short run of the same, for the fast tests. */
/* A FIB of a group, of either family: grp is the group of its family. */
static int
tfib_create_grouped(struct tfib *f, const char *name, bool v6, uint8_t root_bits,
		    unsigned int flags, void *grp)
{
	struct rte_fib_pctrie_conf pconf = { .root_bits = root_bits };

	f->v6 = v6;
	f->key_len = v6 ? 16 : 4;
	if (!v6) {
		struct rte_fib_conf conf = {
			.type = RTE_FIB_PCTRIE,
			.default_nh = DEF_NH,
			.max_routes = 1 << 16,
			.pctrie.conf = &pconf,
			.flags = flags,
		};

		pconf.group = grp;
		f->fib = rte_fib_create(name, SOCKET_ID_ANY, &conf);
		f->dp = rte_fib_get_dp(f->fib);
	} else {
		struct rte_fib6_conf conf = {
			.type = RTE_FIB6_PCTRIE,
			.default_nh = DEF_NH,
			.max_routes = 1 << 16,
			.pctrie.conf = &pconf,
		};

		pconf.group6 = grp;
		f->fib = rte_fib6_create(name, SOCKET_ID_ANY, &conf);
		f->dp = rte_fib6_get_dp(f->fib);
	}
	return f->fib != NULL ? 0 : -rte_errno;
}

static void *
group_create(bool v6, uint8_t root_bits, unsigned int flags)
{
	struct rte_fib_group_conf conf = {
		.type = RTE_FIB_PCTRIE,
		.flags = flags,
		.pctrie.root_bits = root_bits,
	};
	struct rte_fib6_group_conf conf6 = {
		.type = RTE_FIB6_PCTRIE,
		.pctrie.root_bits = root_bits,
	};

	if (!v6)
		return rte_fib_group_create(&conf);
	return rte_fib6_group_create(&conf6);
}

static void
group_free(bool v6, void *grp)
{
	if (!v6)
		rte_fib_group_free(grp);
	else
		rte_fib6_group_free(grp);
}

#define GROUP_FIBS	5
#define GROUP_ROUTES	64
#define GROUP_IPS	150

/*
 * The FIBs of a group hold different routes. Addresses drawn each with a FIB
 * of its own get, from one lookup across the group, the next hops that the
 * lookups in each FIB return, whatever the number of addresses of the call.
 */
static int
group_lookups(bool v6, uint8_t root_bits, unsigned int flags)
{
	static const uint8_t alphabet[] = { 0, 1, 2, 128, 255 };
	static struct route routes[GROUP_FIBS][GROUP_ROUTES];
	static struct rte_ipv6_addr ips6[GROUP_IPS];
	static uint32_t ips4[GROUP_IPS];
	uint64_t one[GROUP_IPS], all[GROUP_IPS];
	const unsigned int key_len = v6 ? 16 : 4;
	struct tfib f[GROUP_FIBS];
	void *dps[GROUP_IPS];
	unsigned int i, j, b, n, differ = 0;
	uint8_t a[KEY_MAX];
	char name[32];
	void *grp;

	grp = group_create(v6, root_bits, flags);
	TEST_ASSERT_NOT_NULL(grp, "group create failed");
	for (j = 0; j < GROUP_FIBS; j++) {
		snprintf(name, sizeof(name), "pctrie_grp%u", j);
		TEST_ASSERT_SUCCESS(tfib_create_grouped(&f[j], name, v6, root_bits,
			flags, grp), "FIB create failed");
		gen_routes(routes[j], GROUP_ROUTES, key_len);
		for (i = 0; i < GROUP_ROUTES; i++) {
			/* next hops that tell the FIBs apart */
			routes[j][i].nh += 10 * j;
			routes[j][i].in = true;
			TEST_ASSERT_SUCCESS(tfib_add_route(&f[j], &routes[j][i]),
				"add failed");
		}
	}
	/* the group lives until its last FIB is freed */
	group_free(v6, grp);

	for (i = 0; i < GROUP_IPS; i++) {
		j = rnd() % GROUP_FIBS;
		memset(a, 0, sizeof(a));
		if (i % 3 != 0) {
			/* next to a route of its FIB */
			memcpy(a, routes[j][rnd() % GROUP_ROUTES].k, key_len);
			a[key_len - 1] ^= rnd() & 1;
		} else {
			for (b = 0; b < key_len; b++)
				a[b] = alphabet[rnd() % RTE_DIM(alphabet)];
		}
		dps[i] = f[j].dp;
		if (!v6) {
			/* in the byte order the FIBs are created for */
			ips4[i] = to_ip4(a);
			if ((flags & RTE_FIB_F_LOOKUP_NETWORK_ORDER) != 0)
				ips4[i] = rte_cpu_to_be_32(ips4[i]);
			rte_fib_lookup_bulk(f[j].fib, &ips4[i], &one[i], 1);
		} else {
			memcpy(ips6[i].a, a, sizeof(ips6[i].a));
			rte_fib6_lookup_bulk(f[j].fib, &ips6[i], &one[i], 1);
		}
		TEST_ASSERT_EQUAL(one[i], longest(routes[j], GROUP_ROUTES, a, DEF_NH),
			"lookup %u differs from the longest match", i);
		differ += one[i] != DEF_NH;
	}
	TEST_ASSERT(differ > GROUP_IPS / 4, "%u lookups match a route", differ);

	for (n = 1; n <= GROUP_IPS; n = n < 40 ? n + 1 : n + 37) {
		memset(all, 0xff, sizeof(all));
		if (!v6)
			TEST_ASSERT_SUCCESS(rte_fib_group_lookup_bulk(grp, dps, ips4,
				all, n), "group lookup failed");
		else
			TEST_ASSERT_SUCCESS(rte_fib6_group_lookup_bulk(grp, dps, ips6,
				all, n), "group lookup failed");
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(all[i], one[i], "lookup %u of %u: next hop %"
				PRIu64 " from the group, %" PRIu64 " from its FIB",
				i, n, all[i], one[i]);
		if (n < GROUP_IPS)
			TEST_ASSERT_EQUAL(all[n], UINT64_MAX,
				"next hop written past the %u asked", n);
	}

	for (j = 0; j < GROUP_FIBS; j++)
		tfib_free(&f[j]);
	return TEST_SUCCESS;
}

static int
test_group_lookup(void)
{
	static const uint8_t bits[] = { 8, 16, 24 };
	unsigned int i;

	rng = 0x2545f4914f6cdd1dULL;
	for (i = 0; i < RTE_DIM(bits); i++) {
		TEST_ASSERT_SUCCESS(group_lookups(false, bits[i], 0),
			"IPv4, root of %u bits", bits[i]);
		TEST_ASSERT_SUCCESS(group_lookups(false, bits[i],
			RTE_FIB_F_LOOKUP_NETWORK_ORDER),
			"IPv4 in network order, root of %u bits", bits[i]);
		TEST_ASSERT_SUCCESS(group_lookups(true, bits[i], 0),
			"IPv6, root of %u bits", bits[i]);
	}
	return TEST_SUCCESS;
}

/* A group refuses what its lookup cannot read like its other FIBs. */
static int
test_group_invalid(void)
{
	struct rte_fib_group_conf conf = { .type = RTE_FIB_PCTRIE };
	struct rte_fib6_group_conf conf6 = { .type = RTE_FIB6_PCTRIE };
	struct rte_fib6_group *grp6;
	struct rte_fib_group *grp;
	struct tfib f, g;

	TEST_ASSERT_NULL(rte_fib_group_create(NULL), "group without configuration");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	conf.pctrie.root_bits = 12;
	TEST_ASSERT_NULL(rte_fib_group_create(&conf), "root of 12 bits");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	conf.pctrie.root_bits = 0;
	conf.flags = ~RTE_FIB_ALLOWED_FLAGS;
	TEST_ASSERT_NULL(rte_fib_group_create(&conf), "unknown flags");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	conf.flags = 0;
	conf.type = RTE_FIB_DIR24_8;
	TEST_ASSERT_NULL(rte_fib_group_create(&conf), "group of DIR24_8 FIBs");
	TEST_ASSERT_EQUAL(rte_errno, ENOTSUP, "rte_errno %d", rte_errno);
	conf.type = RTE_FIB_PCTRIE + 1;
	TEST_ASSERT_NULL(rte_fib_group_create(&conf), "unknown type");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	conf.type = RTE_FIB_PCTRIE;

	TEST_ASSERT_NULL(rte_fib6_group_create(NULL), "group without configuration");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	conf6.type = RTE_FIB6_TRIE;
	TEST_ASSERT_NULL(rte_fib6_group_create(&conf6), "group of TRIE FIBs");
	TEST_ASSERT_EQUAL(rte_errno, ENOTSUP, "rte_errno %d", rte_errno);
	conf6.type = RTE_FIB6_PCTRIE;
	conf6.pctrie.root_bits = 12;
	TEST_ASSERT_NULL(rte_fib6_group_create(&conf6), "root of 12 bits");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	conf6.pctrie.root_bits = 0;
	rte_fib_group_free(NULL);
	rte_fib6_group_free(NULL);

	/* the default root size: 24 bits */
	grp = rte_fib_group_create(&conf);
	TEST_ASSERT_NOT_NULL(grp, "group create failed");
	grp6 = rte_fib6_group_create(&conf6);
	TEST_ASSERT_NOT_NULL(grp6, "group create failed");

	TEST_ASSERT_SUCCESS(tfib_create_grouped(&f, "pctrie_gi", false, 0, 0, grp),
		"FIB with the default root");
	TEST_ASSERT_EQUAL(tfib_create_grouped(&g, "pctrie_gj", false, 16, 0, grp),
		-EINVAL, "FIB of another root size in the group");
	TEST_ASSERT_EQUAL(tfib_create_grouped(&g, "pctrie_gj", false, 24,
		RTE_FIB_F_LOOKUP_NETWORK_ORDER, grp), -EINVAL,
		"FIB of another byte order in the group");
	tfib_free(&f);

	TEST_ASSERT_SUCCESS(tfib_create_grouped(&f, "pctrie_gi", true, 24, 0, grp6),
		"FIB with the default root");
	TEST_ASSERT_EQUAL(tfib_create_grouped(&g, "pctrie_gj", true, 16, 0, grp6),
		-EINVAL, "FIB of another root size in the group");
	tfib_free(&f);

	/* a FIB of one family takes no group of the other */
	{
		struct rte_fib_pctrie_conf pconf = { .group6 = grp6 };
		struct rte_fib_conf c = {
			.type = RTE_FIB_PCTRIE,
			.max_routes = 16,
			.pctrie.conf = &pconf,
		};
		struct rte_fib6_conf c6 = {
			.type = RTE_FIB6_PCTRIE,
			.max_routes = 16,
			.pctrie.conf = &pconf,
		};

		TEST_ASSERT_NULL(rte_fib_create("pctrie_gk", SOCKET_ID_ANY, &c),
			"IPv4 FIB in an IPv6 group");
		TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
		pconf.group6 = NULL;
		pconf.group = grp;
		TEST_ASSERT_NULL(rte_fib6_create("pctrie_gk", SOCKET_ID_ANY, &c6),
			"IPv6 FIB in an IPv4 group");
		TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	}

	rte_fib_group_free(grp);
	rte_fib6_group_free(grp6);
	return TEST_SUCCESS;
}

static int
test_random_quick(void)
{
	rng = 88172645463325252ULL;
	TEST_ASSERT_SUCCESS(random_ops(false, 8, 200, 1500, 1), "IPv4, root 8");
	TEST_ASSERT_SUCCESS(random_ops(true, 16, 200, 1500, 10), "IPv6, root 16");
	TEST_ASSERT_SUCCESS(random_ops(false, 24, 200, 1000, 1000), "IPv4, root 24");
	return TEST_SUCCESS;
}

/*
 * A next hop change rewrites the leaves of the route in place: the shape is
 * the same, no node is taken nor removed, and the routes below keep theirs.
 */
static int
test_next_hop_change(void)
{
	const struct route top = route("20010db8", 32, 1);
	const struct route mid = route("20010db81111", 48, 2);
	const struct route low = route("20010db8111122223333", 80, 3);
	const struct route host = route("20010db8111100000000000000000001", 128, 4);
	uint8_t in_top[KEY_MAX], in_mid[KEY_MAX];
	struct pctrie_check before, after;
	struct tfib f;

	key(in_top, "20010db8ffff");
	key(in_mid, "20010db81111ffff");
	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &top), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &mid), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &low), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &host), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &before), "check failed");

	TEST_ASSERT_SUCCESS(tfib_add(&f, mid.k, mid.len, 20), "change failed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &after), "check failed");
	TEST_ASSERT_EQUAL(after.groups, before.groups, "groups changed");
	TEST_ASSERT_EQUAL(after.skips, before.skips, "skips changed");
	TEST_ASSERT_EQUAL(after.free_groups, before.free_groups, "a group was taken");
	TEST_ASSERT_EQUAL(after.free_skips, before.free_skips, "a skip was taken");
	TEST_ASSERT_EQUAL(after.waiting, 0, "a node was removed");

	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_mid), 20, "new next hop");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_top), 1, "covering route changed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, low.k), 3, "route below changed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, host.k), 4, "host route below changed");

	/* a delete gives the range back to the covering route */
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &mid), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_mid), 1, "covering next hop");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, low.k), 3, "route below changed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &top), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, in_mid), DEF_NH, "default next hop");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, host.k), 4, "host route below changed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");
	tfib_free(&f);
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
	uint8_t k[KEY_MAX] = {0}, g[KEY_MAX] = {0};
	unsigned int lone, again, i;
	uint64_t before, after;
	struct tfib f;
	int ret = 0;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 24,
		RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH), "FIB create failed");

	/* two /32 of 10.0.0.0/24: one group */
	g[0] = 10;
	TEST_ASSERT_SUCCESS(tfib_add(&f, g, 32, 1), "add failed");
	g[3] = 1;
	TEST_ASSERT_SUCCESS(tfib_add(&f, g, 32, 2), "add failed");
	/* lone /32 routes, one skip each, until the pool refuses */
	for (lone = 0; lone < 5000; lone++) {
		k[0] = 20 + lone / 256;
		k[1] = lone % 256;
		k[2] = 7;
		k[3] = 7;
		ret = tfib_add(&f, k, 32, 3);
		if (ret != 0)
			break;
	}
	TEST_ASSERT_EQUAL(ret, -ENOSPC, "pool never full after %u routes", lone);
	TEST_ASSERT(lone > 100, "pool full after %u routes only", lone);
	TEST_ASSERT_SUCCESS(tfib_digest(&f, &before), "check failed");
	TEST_ASSERT_EQUAL(tfib_add(&f, k, 32, 3), -ENOSPC, "second refusal");
	TEST_ASSERT_SUCCESS(tfib_digest(&f, &after), "check failed");
	TEST_ASSERT_EQUAL(after, before, "a refused add changed the table");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, k), DEF_NH, "refused route is visible");

	k[0] = 20;
	k[1] = 0;
	TEST_ASSERT_SUCCESS(tfib_add(&f, k, 32, 4), "next hop change refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, k), 4, "next hop not changed");
	g[3] = 2;
	TEST_ASSERT_SUCCESS(tfib_add(&f, g, 32, 5),
		"route inside an existing group refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, g), 5, "route not added");

	/* the group becomes a skip, then disappears */
	for (i = 0; i < 3; i++) {
		g[3] = 2 - i;
		TEST_ASSERT_SUCCESS(tfib_del(&f, g, 32), "delete failed");
		TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");
	}
	for (i = 0; i < lone; i++) {
		k[0] = 20 + i / 256;
		k[1] = i % 256;
		TEST_ASSERT_SUCCESS(tfib_del(&f, k, 32), "delete failed");
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");

	/* the same routes fit again */
	for (again = 0; again < 5000; again++) {
		k[0] = 20 + again / 256;
		k[1] = again % 256;
		if (tfib_add(&f, k, 32, 3) != 0)
			break;
	}
	TEST_ASSERT(again >= lone, "%u routes fit, then only %u", lone, again);
	tfib_free(&f);
	return TEST_SUCCESS;
}

/*
 * Groups run out before skips: every group can still become a skip when one
 * of its two routes is deleted, with no group nor skip left to take.
 */
static int
test_full_pool_groups(void)
{
	uint8_t k[KEY_MAX] = {0};
	unsigned int pairs, i;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 16,
		RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH), "FIB create failed");
	/* two /24 that differ in their third byte: one group per pair */
	k[0] = 10;
	for (pairs = 0; pairs < 256; pairs++) {
		k[1] = pairs;
		k[2] = 0;
		if (tfib_add(&f, k, 24, 1) != 0)
			break;
		k[2] = 1;
		if (tfib_add(&f, k, 24, 2) != 0) {
			k[2] = 0;
			TEST_ASSERT_SUCCESS(tfib_del(&f, k, 24), "delete failed");
			break;
		}
	}
	TEST_ASSERT(pairs > 10 && pairs < 256, "%u pairs fit", pairs);
	TEST_ASSERT_SUCCESS(tfib_expect(&f, pairs, 0), "one group per pair");

	for (i = 0; i < pairs; i++) {
		k[1] = i;
		k[2] = 1;
		TEST_ASSERT_SUCCESS(tfib_del(&f, k, 24), "delete failed");
		k[2] = 0;
		TEST_ASSERT_EQUAL(tfib_lookup(&f, k), 1, "remaining route");
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, pairs), "one skip per route");
	for (i = 0; i < pairs; i++) {
		k[1] = i;
		TEST_ASSERT_SUCCESS(tfib_del(&f, k, 24), "delete failed");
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
 * With an RCU QS variable, removed nodes wait until the reader reports a
 * quiescent state. A reader that never does makes no update fail nor wait
 * as long as the pool has free nodes.
 */
static int
test_rcu(void)
{
	struct rte_fib6_rcu_config rcu6 = { .mode = RTE_FIB6_QSBR_MODE_SYNC + 1 };
	struct rte_fib_rcu_config rcu = { .mode = RTE_FIB_QSBR_MODE_SYNC + 1 };
	struct pctrie_check c;
	uint8_t k[KEY_MAX] = {10};
	unsigned int i, round;
	struct tfib f, f6;

	rcu.v = qs_create();
	TEST_ASSERT_NOT_NULL(rcu.v, "no memory");
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(rcu.v, 0), "register failed");
	rte_rcu_qsbr_thread_online(rcu.v, 0);

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, false, 24, POOL_SIZE, DEF_NH),
		"FIB create failed");
	/* nodes removed before a reader is declared are free at once */
	TEST_ASSERT_SUCCESS(tfib_add(&f, k, 32, 1), "add failed");
	TEST_ASSERT_SUCCESS(tfib_del(&f, k, 32), "delete failed");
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
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &c), "check failed");
	TEST_ASSERT_EQUAL(c.waiting, 0, "node waiting without a reader");
	TEST_ASSERT_EQUAL(rte_fib_rcu_qsbr_add(f.fib, &rcu), -EEXIST,
		"RCU added twice");

	for (round = 0; round < 500; round++) {
		for (i = 0; i < 8; i++) {
			k[3] = i;
			TEST_ASSERT_SUCCESS(tfib_add(&f, k, 32, 1), "add failed");
		}
		for (i = 0; i < 8; i++) {
			k[3] = i;
			TEST_ASSERT_SUCCESS(tfib_del(&f, k, 32), "delete failed");
		}
	}
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &c), "check failed");
	TEST_ASSERT_EQUAL(c.groups + c.skips, 0, "nodes still in the table");
	TEST_ASSERT(c.waiting >= 500, "only %" PRIu64 " nodes wait for the reader",
		c.waiting);

	rte_rcu_qsbr_quiescent(rcu.v, 0);
	k[3] = 0;
	TEST_ASSERT_SUCCESS(tfib_add(&f, k, 32, 1), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &c), "check failed");
	TEST_ASSERT_EQUAL(c.waiting, 0, "nodes not taken back after a grace period");

	rte_rcu_qsbr_thread_offline(rcu.v, 0);
	rte_rcu_qsbr_thread_unregister(rcu.v, 0);
	tfib_free(&f);
	rte_free(rcu.v);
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
	struct pctrie_check c;
	struct tfib f;

	rcu.v = qs_create();
	TEST_ASSERT_NOT_NULL(rcu.v, "no memory");
	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, true, 16, POOL_SIZE, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");

	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &a), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &b), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &c), "check failed");
	TEST_ASSERT_EQUAL(c.waiting, 0, "node waiting after a blocking add");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &a), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &b), "delete failed");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, &c), "check failed");
	TEST_ASSERT_EQUAL(c.waiting, 0, "node waiting after a blocking delete");
	TEST_ASSERT_EQUAL(c.groups + c.skips, 0, "nodes left");

	tfib_free(&f);
	rte_free(rcu.v);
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
	uint8_t k[KEY_MAX] = {20, 0, 7, 7};
	unsigned int lone, again, i;
	struct tfib f;

	rcu.v = qs_create();
	TEST_ASSERT_NOT_NULL(rcu.v, "no memory");
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(rcu.v, 0), "register failed");
	rte_rcu_qsbr_thread_online(rcu.v, 0);
	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_exhausted", false, 24,
		RTE_FIB_PCTRIE_MIN_SIZE, DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");

	for (lone = 0; lone < 5000; lone++) {
		k[0] = 20 + lone / 256;
		k[1] = lone % 256;
		if (tfib_add(&f, k, 32, 3) != 0)
			break;
	}
	/* every skip now waits for the reader, which never reports */
	for (i = 0; i < lone; i++) {
		k[0] = 20 + i / 256;
		k[1] = i % 256;
		TEST_ASSERT_SUCCESS(tfib_del(&f, k, 32), "delete failed");
	}
	rte_rcu_qsbr_thread_offline(rcu.v, 0);
	for (again = 0; again < lone; again++) {
		k[0] = 20 + again / 256;
		k[1] = again % 256;
		TEST_ASSERT_SUCCESS(tfib_add(&f, k, 32, 3),
			"add %u refused although nodes only wait", again);
	}
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");

	rte_rcu_qsbr_thread_unregister(rcu.v, 0);
	tfib_free(&f);
	rte_free(rcu.v);
	return TEST_SUCCESS;
}

/*
 * A reader thread looks up addresses of a stable route while the writer adds
 * and deletes routes that split and merge the nodes on its path: it must
 * always get the next hop of the stable route.
 */
#define READER_UPDATES	30000

static struct tfib reader_fib;
static struct rte_rcu_qsbr *reader_qs;
static RTE_ATOMIC(bool) reader_stop;
static RTE_ATOMIC(uint64_t) reader_errors;
static RTE_ATOMIC(uint64_t) reader_lookups;

static int
reader_main(void *arg)
{
	struct rte_ipv6_addr probe[2];
	uint64_t nh[2];

	RTE_SET_USED(arg);
	key(probe[0].a, "20010db81111222233335555");
	key(probe[1].a, "20010db8111122223333000000000001");
	rte_rcu_qsbr_thread_register(reader_qs, 0);
	rte_rcu_qsbr_thread_online(reader_qs, 0);
	while (!rte_atomic_load_explicit(&reader_stop, rte_memory_order_relaxed)) {
		rte_fib6_lookup_bulk(reader_fib.fib, probe, nh, 2);
		if (nh[0] != 1 || nh[1] != 1)
			rte_atomic_fetch_add_explicit(&reader_errors, 1,
				rte_memory_order_relaxed);
		rte_atomic_fetch_add_explicit(&reader_lookups, 1,
			rte_memory_order_relaxed);
		rte_rcu_qsbr_quiescent(reader_qs, 0);
	}
	rte_rcu_qsbr_thread_offline(reader_qs, 0);
	rte_rcu_qsbr_thread_unregister(reader_qs, 0);
	return 0;
}

static int
test_rcu_reader(void)
{
	const struct route stable = route("20010db8111122223333", 80, 1);
	/* none of them is longer than the stable route on the probed addresses */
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
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	unsigned int i;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}
	reader_qs = qs_create();
	TEST_ASSERT_NOT_NULL(reader_qs, "no memory");
	rcu.v = reader_qs;
	TEST_ASSERT_SUCCESS(tfib_create(&reader_fib, __func__, true, 16, POOL_SIZE,
		DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(reader_fib.fib, &rcu),
		"RCU add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&reader_fib, &stable), "add failed");

	rte_atomic_store_explicit(&reader_stop, false, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&reader_errors, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&reader_lookups, 0, rte_memory_order_relaxed);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(reader_main, NULL, worker),
		"reader launch failed");

	rng = 88172645463325252ULL;
	for (i = 0; i < READER_UPDATES; i++) {
		struct route *r = &churn[rnd() % RTE_DIM(churn)];

		if (!r->in)
			TEST_ASSERT_SUCCESS(tfib_add_route(&reader_fib, r), "add failed");
		else
			TEST_ASSERT_SUCCESS(tfib_del_route(&reader_fib, r),
				"delete failed");
		r->in = !r->in;
	}
	rte_atomic_store_explicit(&reader_stop, true, rte_memory_order_relaxed);
	rte_eal_wait_lcore(worker);

	TEST_ASSERT(rte_atomic_load_explicit(&reader_lookups,
		rte_memory_order_relaxed) > 0, "the reader did not run");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&reader_errors,
		rte_memory_order_relaxed), 0, "the reader got a wrong next hop");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(reader_fib.dp, NULL), "check failed");
	tfib_free(&reader_fib);
	rte_free(reader_qs);
	return TEST_SUCCESS;
}

/*
 * With RTE_FIB_F_LOOKUP_NETWORK_ORDER the lookup addresses are in network
 * byte order, the routes still in host byte order.
 */
static int
test_network_order(void)
{
	struct rte_fib_pctrie_conf pconf = { .max_size = POOL_SIZE };
	struct rte_fib_conf conf = {
		.type = RTE_FIB_PCTRIE,
		.default_nh = DEF_NH,
		.max_routes = 16,
		.flags = RTE_FIB_F_LOOKUP_NETWORK_ORDER,
		.pctrie.conf = &pconf,
	};
	uint32_t ips[5] = {
		RTE_BE32(RTE_IPV4(10, 1, 2, 3)),	/* the /16, in the root */
		RTE_BE32(RTE_IPV4(10, 1, 9, 7)),	/* the /32, in the group */
		RTE_BE32(RTE_IPV4(10, 1, 9, 130)),	/* the /25, in the group */
		RTE_BE32(RTE_IPV4(10, 2, 0, 9)),	/* the lone /32, a skip */
		RTE_BE32(RTE_IPV4(11, 0, 0, 1)),	/* no route */
	};
	uint64_t nh[5], one;
	struct rte_fib *fib;
	unsigned int i;

	fib = rte_fib_create(__func__, SOCKET_ID_ANY, &conf);
	TEST_ASSERT_NOT_NULL(fib, "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 1, 0, 0), 16, 1), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 1, 9, 7), 32, 2), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 1, 9, 128), 25, 3), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(fib, RTE_IPV4(10, 2, 0, 9), 32, 4), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_lookup_bulk(fib, ips, nh, 5), "lookup failed");
	TEST_ASSERT_EQUAL(nh[0], 1, "/16: next hop %" PRIu64, nh[0]);
	TEST_ASSERT_EQUAL(nh[1], 2, "/32: next hop %" PRIu64, nh[1]);
	TEST_ASSERT_EQUAL(nh[2], 3, "/25: next hop %" PRIu64, nh[2]);
	TEST_ASSERT_EQUAL(nh[3], 4, "lone /32: next hop %" PRIu64, nh[3]);
	TEST_ASSERT_EQUAL(nh[4], DEF_NH, "no route: next hop %" PRIu64, nh[4]);
	/* a single address takes a path of its own */
	for (i = 0; i < RTE_DIM(ips); i++) {
		TEST_ASSERT_SUCCESS(rte_fib_lookup_bulk(fib, &ips[i], &one, 1),
			"lookup failed");
		TEST_ASSERT_EQUAL(one, nh[i], "address %u alone: next hop %" PRIu64,
			i, one);
	}
	rte_fib_free(fib);
	return TEST_SUCCESS;
}

/* A bulk lookup of any size, shorter and longer than the prefetch distance. */
static int
test_bulk(void)
{
	const struct route r6 = route("20010db8111122223333", 80, 1);
	struct rte_ipv6_addr ip6[40];
	uint32_t ip4[40];
	uint64_t nh[41];
	unsigned int n, i;
	struct tfib f4, f6;

	TEST_ASSERT_SUCCESS(tfib_create(&f4, "pctrie_bulk4", false, 24, POOL_SIZE,
		DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create(&f6, "pctrie_bulk6", true, 16, POOL_SIZE,
		DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_add(f4.fib, RTE_IPV4(10, 0, 0, 0), 8, 1), "add");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, &r6), "add failed");
	for (i = 0; i < RTE_DIM(ip4); i++) {
		/* even: in the route, odd: outside */
		ip4[i] = RTE_IPV4(10 + i % 2, i, i, i);
		memcpy(ip6[i].a, r6.k, KEY_MAX);
		ip6[i].a[9] ^= i % 2;
		ip6[i].a[15] = i;
	}
	for (n = 0; n <= RTE_DIM(ip4); n++) {
		memset(nh, 0xa5, sizeof(nh));
		rte_fib_lookup_bulk(f4.fib, ip4, nh, n);
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(nh[i], i % 2 == 0 ? 1 : DEF_NH,
				"IPv4 address %u of %u", i, n);
		TEST_ASSERT_EQUAL(nh[n], UINT64_C(0xa5a5a5a5a5a5a5a5),
			"IPv4 bulk of %u wrote too far", n);
		memset(nh, 0xa5, sizeof(nh));
		rte_fib6_lookup_bulk(f6.fib, ip6, nh, n);
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(nh[i], i % 2 == 0 ? 1 : DEF_NH,
				"IPv6 address %u of %u", i, n);
		TEST_ASSERT_EQUAL(nh[n], UINT64_C(0xa5a5a5a5a5a5a5a5),
			"IPv6 bulk of %u wrote too far", n);
	}
	tfib_free(&f4);
	tfib_free(&f6);
	return TEST_SUCCESS;
}

/* The memory of the nodes in the FIBs of a pool, and whether some wait. */
static int
pool_expect(struct rte_fib_pool *pool, uint64_t groups, uint64_t skips,
	    bool waiting)
{
	size_t used = groups * sizeof(struct pctrie_group) +
		skips * sizeof(struct pctrie_skip);
	struct rte_fib_pool_stats st;

	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &st), "stats failed");
	TEST_ASSERT_EQUAL(st.used, used, "pool: %zu bytes used, expected %zu",
		st.used, used);
	TEST_ASSERT_EQUAL(st.waiting != 0, waiting, "pool: %zu bytes waiting",
		st.waiting);
	return TEST_SUCCESS;
}

static int
test_pool_invalid(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = POOL_SIZE,
	};
	struct rte_fib_pctrie_conf conf = { .max_size = POOL_SIZE };
	struct rte_fib_pool_stats st;
	struct rte_fib_pool *pool;
	struct tfib f;

	TEST_ASSERT_NULL(rte_fib_pool_create(NULL, SOCKET_ID_ANY, &pconf),
		"pool created without a name");
	TEST_ASSERT_NULL(rte_fib_pool_create(__func__, SOCKET_ID_ANY, NULL),
		"pool created without a configuration");
	pconf.max_size = RTE_FIB_PCTRIE_MIN_SIZE - 1;
	TEST_ASSERT_NULL(rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf),
		"pool created too small");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	pconf.max_size = POOL_SIZE;
	pconf.type = (enum rte_fib_pool_type)99;
	TEST_ASSERT_NULL(rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf),
		"pool of an unknown type created");
	pconf.type = RTE_FIB_POOL_PCTRIE;
	rte_fib_pool_free(NULL);

	pconf.max_size = POOL_SIZE;
	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_EQUAL(rte_fib_pool_get_stats(NULL, &st), -EINVAL,
		"stats of no pool");
	TEST_ASSERT_EQUAL(rte_fib_pool_get_stats(pool, NULL), -EINVAL,
		"stats to nowhere");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &st), "stats failed");
	TEST_ASSERT_EQUAL(st.size, 0, "memory taken before any node is needed");
	TEST_ASSERT_EQUAL(st.max_size, POOL_SIZE, "limit of %zu bytes", st.max_size);
	TEST_ASSERT_SUCCESS(pool_expect(pool, 0, 0, false), "new pool");

	/* a shared pool has its own size */
	conf.pool = pool;
	TEST_ASSERT_EQUAL(tfib_create_conf(&f, __func__, false, &conf, DEF_NH),
		-EINVAL, "FIB size given with a shared pool");
	/* a pool of another type is refused */
	conf.max_size = 0;
	pool->type = (enum rte_fib_pool_type)99;
	TEST_ASSERT_EQUAL(tfib_create_conf(&f, __func__, false, &conf, DEF_NH),
		-EINVAL, "pool of another type accepted");
	pool->type = RTE_FIB_POOL_PCTRIE;
	TEST_ASSERT_SUCCESS(tfib_create_conf(&f, __func__, false, &conf, DEF_NH),
		"FIB create failed");
	tfib_free(&f);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

/*
 * Without a configuration, a FIB gets a private pool with no limit and the
 * default root.
 */
static int
test_defaults(void)
{
	const struct route r4 = route("0a000101", 32, 1);
	const struct route r6 = route("20010db8000000000000000000000001", 128, 2);
	struct tfib f4, f6;

	TEST_ASSERT_SUCCESS(tfib_create_conf(&f4, "pctrie_def4", false, NULL, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_conf(&f6, "pctrie_def6", true, NULL, DEF_NH),
		"FIB6 create failed");
	TEST_ASSERT_EQUAL(((struct pctrie_tbl *)f4.dp)->root_bits, 24, "IPv4 root");
	TEST_ASSERT_EQUAL(((struct pctrie_tbl *)f6.dp)->root_bits, 24, "IPv6 root");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f4, &r4), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, &r6), "add failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f4, r4.k), 1, "IPv4 lookup");
	TEST_ASSERT_EQUAL(tfib_lookup(&f6, r6.k), 2, "IPv6 lookup");
	tfib_free(&f4);
	tfib_free(&f6);
	return TEST_SUCCESS;
}

/*
 * A pool takes memory chunk by chunk when nodes are needed, and without a
 * limit an add never runs out of nodes. Once the routes are deleted, it only
 * keeps one chunk of each kind of node.
 */
static int
test_pool_grow(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = 0,
	};
	struct rte_fib_pool_stats st;
	struct rte_fib_pool *pool;
	uint8_t k[KEY_MAX];
	size_t size = 0;
	unsigned int i, grew = 0;
	struct tfib f;

	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &st), "stats failed");
	TEST_ASSERT(st.size == 0 && st.max_size == 0, "new pool of %zu bytes, "
		"limit %zu", st.size, st.max_size);
	TEST_ASSERT_SUCCESS(tfib_create_shared(&f, __func__, true, 16, pool),
		"FIB create failed");

	/* lone /128 in distinct root slots, one skip each */
	key(k, "20010db8000000000000000000000001");
	for (i = 0; i < 20000; i++) {
		k[0] = 0x20 + i / 256;
		k[1] = i % 256;
		TEST_ASSERT_SUCCESS(tfib_add(&f, k, 128, 1), "add %u refused", i);
		TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &st), "stats failed");
		TEST_ASSERT(st.size >= size && st.size % PCTRIE_CHUNK_SIZE == 0,
			"pool of %zu bytes after %zu", st.size, size);
		grew += st.size > size;
		size = st.size;
	}
	TEST_ASSERT_EQUAL(st.used, 20000 * sizeof(struct pctrie_skip),
		"%zu bytes used", st.used);
	TEST_ASSERT(grew > 10, "the pool grew %u times only", grew);
	/* the deletes of these skips need no skip: at most one chunk per kind spare */
	TEST_ASSERT(st.size <= 2 * st.used + 2 * PCTRIE_CHUNK_SIZE,
		"pool of %zu bytes for %zu used", st.size, st.used);
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");

	for (i = 0; i < 20000; i++) {
		k[0] = 0x20 + i / 256;
		k[1] = i % 256;
		TEST_ASSERT_SUCCESS(tfib_del(&f, k, 128), "delete failed");
	}
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &st), "stats failed");
	TEST_ASSERT(st.used == 0 && st.size <= 2 * PCTRIE_CHUNK_SIZE,
		"%zu bytes used, pool of %zu", st.used, st.size);
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");
	tfib_free(&f);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

static size_t
pool_size(struct rte_fib_pool *pool)
{
	struct rte_fib_pool_stats st;

	if (rte_fib_pool_get_stats(pool, &st) != 0)
		return SIZE_MAX;
	return st.size;
}

/* Add or delete lone /128 routes, one skip each, in distinct root slots. */
static int
lone_routes(struct tfib *f, unsigned int first, unsigned int n, bool add)
{
	uint8_t k[KEY_MAX];
	unsigned int i;

	key(k, "20010db8000000000000000000000001");
	for (i = first; i < first + n; i++) {
		k[0] = 0x20 + i / 256;
		k[1] = i % 256;
		if (add)
			TEST_ASSERT_SUCCESS(tfib_add(f, k, 128, 1), "add %u failed", i);
		else
			TEST_ASSERT_SUCCESS(tfib_del(f, k, 128), "delete %u failed", i);
	}
	return TEST_SUCCESS;
}

/*
 * The chunks whose nodes are all free are given back to the system, but one
 * of each kind: a route added and deleted again and again does not take and
 * give back a chunk each time. A freed FIB gives its memory back.
 */
static int
test_pool_shrink(void)
{
	struct rte_fib_pool_conf pconf = { .type = RTE_FIB_POOL_PCTRIE };
	struct rte_fib_pool *pool;
	size_t size, spare;
	unsigned int i;
	struct tfib a, b;

	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&a, "pctrie_shrink_a", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&b, "pctrie_shrink_b", true, 16, pool),
		"FIB create failed");

	TEST_ASSERT_SUCCESS(lone_routes(&a, 0, 20000, true), "add");
	size = pool_size(pool);
	TEST_ASSERT(size >= 20000 * sizeof(struct pctrie_skip), "pool of %zu bytes",
		size);
	TEST_ASSERT_SUCCESS(lone_routes(&a, 0, 20000, false), "delete");
	spare = pool_size(pool);
	TEST_ASSERT(spare <= 2 * PCTRIE_CHUNK_SIZE, "%zu bytes kept", spare);
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(a.dp, NULL), "check failed");

	for (i = 0; i < 10; i++) {
		TEST_ASSERT_SUCCESS(lone_routes(&a, 0, 1, true), "add");
		TEST_ASSERT_SUCCESS(lone_routes(&a, 0, 1, false), "delete");
		TEST_ASSERT_EQUAL(pool_size(pool), spare,
			"memory taken and given back by one route");
	}

	/* a freed FIB gives its memory back, the other one keeps its nodes */
	TEST_ASSERT_SUCCESS(lone_routes(&a, 0, 20000, true), "add");
	TEST_ASSERT_SUCCESS(lone_routes(&b, 30000, 10, true), "add");
	tfib_free(&a);
	TEST_ASSERT(pool_size(pool) <= 3 * PCTRIE_CHUNK_SIZE, "%zu bytes kept",
		pool_size(pool));
	TEST_ASSERT_SUCCESS(tfib_expect(&b, 0, 10), "the other FIB");
	TEST_ASSERT_SUCCESS(lone_routes(&b, 30000, 10, false), "delete");
	tfib_free(&b);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

/*
 * The nodes waiting for a reader keep their chunk, given back once the reader
 * has reported a quiescent state, at the next update.
 */
static int
test_pool_shrink_rcu(void)
{
	struct rte_fib_pool_conf pconf = { .type = RTE_FIB_POOL_PCTRIE };
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	struct rte_fib_pool_stats st;
	struct rte_fib_pool *pool;
	struct tfib f;

	rcu.v = qs_create();
	TEST_ASSERT_NOT_NULL(rcu.v, "no memory");
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(rcu.v, 0), "register failed");
	rte_rcu_qsbr_thread_online(rcu.v, 0);
	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&f, __func__, true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(f.fib, &rcu), "RCU add failed");

	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, 5000, true), "add");
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, 5000, false), "delete");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &st), "stats failed");
	TEST_ASSERT_EQUAL(st.waiting, 5000 * sizeof(struct pctrie_skip),
		"%zu bytes waiting", st.waiting);
	TEST_ASSERT(st.size >= st.waiting, "chunks of waiting nodes given back");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");

	/* left: the chunk of the new route, and one empty chunk of each kind */
	rte_rcu_qsbr_quiescent(rcu.v, 0);
	TEST_ASSERT_SUCCESS(lone_routes(&f, 0, 1, true), "add");
	TEST_ASSERT(pool_size(pool) <= 3 * PCTRIE_CHUNK_SIZE,
		"%zu bytes kept after the grace period", pool_size(pool));
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f.dp, NULL), "check failed");

	rte_rcu_qsbr_thread_offline(rcu.v, 0);
	rte_rcu_qsbr_thread_unregister(rcu.v, 0);
	tfib_free(&f);
	rte_fib_pool_free(pool);
	rte_free(rcu.v);
	return TEST_SUCCESS;
}

/*
 * An IPv4 and an IPv6 FIB share a pool: it counts the nodes of both, a freed
 * FIB gives its nodes back, and the pool lives until its last FIB is freed.
 */
static int
test_shared_pool(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = POOL_SIZE,
	};
	const struct route a4 = route("0a000101", 32, 10);
	const struct route b4 = route("0a000102", 32, 11);
	const struct route a6 = route("20010db8000000000000000000000001", 128, 20);
	struct rte_fib_pool *pool;
	struct tfib f4, f6;

	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&f4, "pctrie_shared4", false, 24, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&f6, "pctrie_shared6", true, 16, pool),
		"FIB6 create failed");

	TEST_ASSERT_SUCCESS(tfib_add_route(&f4, &a4), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, &a6), "add failed");
	TEST_ASSERT_SUCCESS(pool_expect(pool, 0, 2, false), "one skip per FIB");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f4, &b4), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 1, 0), "IPv4 FIB");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "IPv6 FIB");
	TEST_ASSERT_SUCCESS(pool_expect(pool, 1, 1, false), "both FIBs");
	TEST_ASSERT_EQUAL(tfib_lookup(&f4, a4.k), 10, "IPv4 lookup");
	TEST_ASSERT_EQUAL(tfib_lookup(&f4, b4.k), 11, "IPv4 lookup");
	TEST_ASSERT_EQUAL(tfib_lookup(&f6, a6.k), 20, "IPv6 lookup");

	/* a freed FIB gives its nodes back to the pool at once */
	tfib_free(&f4);
	TEST_ASSERT_SUCCESS(pool_expect(pool, 0, 1, false), "IPv6 FIB left");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "IPv6 FIB");
	TEST_ASSERT_EQUAL(tfib_lookup(&f6, a6.k), 20, "IPv6 lookup");

	/* released by its creator, the pool lives as long as its last FIB */
	rte_fib_pool_free(pool);
	TEST_ASSERT_SUCCESS(tfib_del_route(&f6, &a6), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, &a6), "add failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "IPv6 FIB");
	tfib_free(&f6);
	return TEST_SUCCESS;
}

/*
 * Two FIBs fill a small shared pool. One FIB taking the last nodes makes the
 * adds of the other fail cleanly, never its next hop changes nor its deletes.
 */
static int
test_shared_pool_full(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = RTE_FIB_PCTRIE_MIN_SIZE,
	};
	uint8_t k[KEY_MAX] = {0}, g[KEY_MAX] = {10};
	struct rte_fib_pool *pool;
	unsigned int pairs = 3, lone, i;
	uint64_t before, after;
	struct tfib a, b;
	int ret = 0;

	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&a, "pctrie_full_a", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&b, "pctrie_full_b", false, 16, pool),
		"FIB create failed");

	/* b: pairs of /24 that differ in their third byte, one group each */
	for (i = 0; i < pairs; i++) {
		g[1] = i;
		g[2] = 0;
		TEST_ASSERT_SUCCESS(tfib_add(&b, g, 24, 1), "add failed");
		g[2] = 1;
		TEST_ASSERT_SUCCESS(tfib_add(&b, g, 24, 2), "add failed");
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&b, pairs, 0), "one group per pair");

	/* a: lone /128, one skip each, until the shared pool refuses */
	key(k, "20010db8000000000000000000000001");
	for (lone = 0; lone < 5000; lone++) {
		k[4] = lone >> 8;
		k[5] = lone;
		ret = tfib_add(&a, k, 128, 3);
		if (ret != 0)
			break;
	}
	TEST_ASSERT_EQUAL(ret, -ENOSPC, "pool never full after %u routes", lone);

	/* b: a lone /24 needs a skip, refused without changing b */
	TEST_ASSERT_SUCCESS(tfib_digest(&b, &before), "check failed");
	g[1] = 200;
	g[2] = 0;
	TEST_ASSERT_EQUAL(tfib_add(&b, g, 24, 1), -ENOSPC, "skip taken");
	TEST_ASSERT_SUCCESS(tfib_digest(&b, &after), "check failed");
	TEST_ASSERT_EQUAL(after, before, "a refused add changed the FIB");
	TEST_ASSERT_EQUAL(tfib_lookup(&b, g), DEF_NH, "refused route is visible");

	/* b: what needs no node still works */
	TEST_ASSERT_SUCCESS(tfib_add(&b, g, 16, 4), "route in the root refused");
	TEST_ASSERT_SUCCESS(tfib_del(&b, g, 16), "delete failed");
	g[1] = 0;
	TEST_ASSERT_SUCCESS(tfib_add(&b, g, 24, 5), "next hop change refused");
	TEST_ASSERT_EQUAL(tfib_lookup(&b, g), 5, "next hop not changed");
	g[2] = 2;
	TEST_ASSERT_SUCCESS(tfib_add(&b, g, 24, 6), "route in a group refused");
	TEST_ASSERT_SUCCESS(tfib_del(&b, g, 24), "delete failed");

	/* b: each group becomes a skip, with the skips a has left */
	for (i = 0; i < pairs; i++) {
		g[1] = i;
		g[2] = 1;
		TEST_ASSERT_SUCCESS(tfib_del(&b, g, 24), "delete failed");
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&b, 0, pairs), "one skip per route");

	for (i = 0; i < lone; i++) {
		k[4] = i >> 8;
		k[5] = i;
		TEST_ASSERT_SUCCESS(tfib_del(&a, k, 128), "delete failed");
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&a, 0, 0), "a empty");
	g[1] = 200;
	g[2] = 0;
	TEST_ASSERT_SUCCESS(tfib_add(&b, g, 24, 1), "add refused once a is empty");

	tfib_free(&a);
	tfib_free(&b);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

/* A shared pool takes one RCU QSBR variable, until its last FIB is freed. */
static int
test_shared_pool_rcu(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = POOL_SIZE,
	};
	struct rte_fib_rcu_config rcu = { .mode = RTE_FIB_QSBR_MODE_DQ };
	struct rte_fib_rcu_config other = { .mode = RTE_FIB_QSBR_MODE_DQ };
	struct rte_fib6_rcu_config other6 = { .mode = RTE_FIB6_QSBR_MODE_SYNC };
	struct rte_fib_pool *pool;
	uint8_t k[KEY_MAX] = {10};
	struct pctrie_check c;
	uint64_t waiting;
	unsigned int i;
	struct tfib a, b, d;

	rcu.v = qs_create();
	other.v = qs_create();
	TEST_ASSERT(rcu.v != NULL && other.v != NULL, "no memory");
	other6.v = other.v;
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(rcu.v, 0), "register failed");
	rte_rcu_qsbr_thread_online(rcu.v, 0);
	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&a, "pctrie_rcu_a", false, 24, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&b, "pctrie_rcu_b", false, 24, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&d, "pctrie_rcu_d", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_rcu_qsbr_add(a.fib, &rcu), "RCU add failed");
	TEST_ASSERT_EQUAL(rte_fib_rcu_qsbr_add(b.fib, &other), -EINVAL,
		"another RCU QSBR variable accepted in the pool");
	TEST_ASSERT_EQUAL(rte_fib6_rcu_qsbr_add(d.fib, &other6), -EINVAL,
		"another RCU QSBR variable accepted in the pool");

	/* b has no variable: its nodes wait for the readers of the pool */
	for (i = 0; i < 8; i++) {
		k[3] = i;
		TEST_ASSERT_SUCCESS(tfib_add(&b, k, 32, 1), "add failed");
	}
	for (i = 0; i < 8; i++) {
		k[3] = i;
		TEST_ASSERT_SUCCESS(tfib_del(&b, k, 32), "delete failed");
	}
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(b.dp, &c), "check failed");
	TEST_ASSERT(c.waiting > 0, "nodes of a FIB without variable freed under a reader");
	waiting = c.waiting;
	for (i = 0; i < 8; i++) {
		k[3] = i;
		TEST_ASSERT_SUCCESS(tfib_add(&a, k, 32, 1), "add failed");
	}
	for (i = 0; i < 8; i++) {
		k[3] = i;
		TEST_ASSERT_SUCCESS(tfib_del(&a, k, 32), "delete failed");
	}
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(a.dp, &c), "check failed");
	TEST_ASSERT(c.waiting > waiting, "nodes freed under a stalled reader");
	TEST_ASSERT_SUCCESS(pool_expect(pool, 0, 0, true), "pool");

	/* the reader still holds back its grace period: other FIBs remain */
	tfib_free(&a);
	TEST_ASSERT_SUCCESS(pool_expect(pool, 0, 0, true), "nodes freed under a reader");
	tfib_free(&b);
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(d.dp, NULL), "check failed");
	/* the last FIB: no lookup can reach the removed nodes any more */
	tfib_free(&d);
	TEST_ASSERT_SUCCESS(pool_expect(pool, 0, 0, false), "nodes of a pool without FIB wait");

	/* the pool forgot the variable of its former FIBs */
	TEST_ASSERT_SUCCESS(tfib_create_shared(&d, "pctrie_rcu_d", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(d.fib, &other6),
		"RCU add refused on a pool without FIB");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(d.dp, NULL), "check failed");

	rte_rcu_qsbr_thread_offline(rcu.v, 0);
	rte_rcu_qsbr_thread_unregister(rcu.v, 0);
	tfib_free(&d);
	rte_fib_pool_free(pool);
	rte_free(rcu.v);
	rte_free(other.v);
	return TEST_SUCCESS;
}

/*
 * The shared pool is empty but for nodes removed from another FIB, waiting
 * for readers that have gone: an add takes them back instead of failing.
 */
static int
test_shared_pool_exhausted_rcu(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = RTE_FIB_PCTRIE_MIN_SIZE,
	};
	struct rte_fib_rcu_config rcu = { .mode = RTE_FIB_QSBR_MODE_DQ };
	uint8_t k4[KEY_MAX] = {20, 0, 7, 7}, k6[KEY_MAX];
	struct rte_fib_pool *pool;
	unsigned int lone, i;
	struct tfib a, b;

	rcu.v = qs_create();
	TEST_ASSERT_NOT_NULL(rcu.v, "no memory");
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(rcu.v, 0), "register failed");
	rte_rcu_qsbr_thread_online(rcu.v, 0);
	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&a, "pctrie_exh_a", false, 24, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&b, "pctrie_exh_b", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_rcu_qsbr_add(a.fib, &rcu), "RCU add failed");

	for (lone = 0; lone < 5000; lone++) {
		k4[0] = 20 + lone / 256;
		k4[1] = lone % 256;
		if (tfib_add(&a, k4, 32, 3) != 0)
			break;
	}
	/* every skip of a now waits for the reader */
	for (i = 0; i < lone; i++) {
		k4[0] = 20 + i / 256;
		k4[1] = i % 256;
		TEST_ASSERT_SUCCESS(tfib_del(&a, k4, 32), "delete failed");
	}
	rte_rcu_qsbr_thread_offline(rcu.v, 0);

	/* lone /128 in distinct root slots: one skip each, like the routes of a */
	key(k6, "20010db8000000000000000000000001");
	for (i = 0; i < lone; i++) {
		k6[0] = 0x20 + i / 256;
		k6[1] = i % 256;
		TEST_ASSERT_SUCCESS(tfib_add(&b, k6, 128, 4),
			"add %u refused although nodes of the other FIB only wait", i);
	}
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(b.dp, NULL), "check failed");

	rte_rcu_qsbr_thread_unregister(rcu.v, 0);
	tfib_free(&a);
	tfib_free(&b);
	rte_fib_pool_free(pool);
	rte_free(rcu.v);
	return TEST_SUCCESS;
}

/*
 * The free nodes of a shared pool are all taken or wait for the reader of
 * another FIB, which reports a quiescent state a little later: an add waits
 * for it, and takes the nodes of the other FIB back.
 */
static struct rte_rcu_qsbr *late_qs;
static RTE_ATOMIC(bool) late_go;

static int
late_reader_main(void *arg)
{
	RTE_SET_USED(arg);
	while (!rte_atomic_load_explicit(&late_go, rte_memory_order_acquire))
		rte_pause();
	rte_delay_ms(50);
	rte_rcu_qsbr_quiescent(late_qs, 0);
	rte_rcu_qsbr_thread_offline(late_qs, 0);
	return 0;
}

static int
test_shared_pool_wait_other(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = RTE_FIB_PCTRIE_MIN_SIZE,
	};
	struct rte_fib_rcu_config rcu = { .mode = RTE_FIB_QSBR_MODE_DQ };
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	uint8_t k4[KEY_MAX] = {20, 0, 7, 7}, k6[KEY_MAX];
	struct rte_fib_pool *pool;
	struct pctrie_check c;
	unsigned int churn;
	struct tfib a, b;
	int ret;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}
	late_qs = qs_create();
	TEST_ASSERT_NOT_NULL(late_qs, "no memory");
	rcu.v = late_qs;
	/* the reader of a: online, it will not report until told to */
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(late_qs, 0), "register failed");
	rte_rcu_qsbr_thread_online(late_qs, 0);
	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&a, "pctrie_late_a", false, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&b, "pctrie_late_b", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_rcu_qsbr_add(a.fib, &rcu), "RCU add failed");

	key(k6, "20010db8000000000000000000000001");
	TEST_ASSERT_SUCCESS(tfib_add(&b, k6, 128, 4), "add failed");

	/* a adds and deletes a route until its removed skips fill the pool */
	for (churn = 0; churn < 100000; churn++) {
		TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(b.dp, &c), "check failed");
		if (c.free_skips < 3)
			break;
		TEST_ASSERT_SUCCESS(tfib_add(&a, k4, 32, 3), "add failed");
		TEST_ASSERT_SUCCESS(tfib_del(&a, k4, 32), "delete failed");
	}
	TEST_ASSERT(churn > 100 && churn < 100000, "%u rounds to fill the pool", churn);

	/* b needs a skip: only the reader of a can give one back */
	rte_atomic_store_explicit(&late_go, false, rte_memory_order_relaxed);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(late_reader_main, NULL, worker),
		"reader launch failed");
	rte_atomic_store_explicit(&late_go, true, rte_memory_order_release);
	k6[0] = 0x30;
	ret = tfib_add(&b, k6, 128, 5);
	rte_eal_wait_lcore(worker);
	TEST_ASSERT_SUCCESS(ret, "add refused: the nodes of the other FIB were not waited for");
	TEST_ASSERT_EQUAL(tfib_lookup(&b, k6), 5, "route not added");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(b.dp, NULL), "check failed");

	rte_rcu_qsbr_thread_unregister(late_qs, 0);
	tfib_free(&a);
	tfib_free(&b);
	rte_fib_pool_free(pool);
	rte_free(late_qs);
	return TEST_SUCCESS;
}

/*
 * Two FIBs of the same pool, one IPv4 and one IPv6, are updated in turn at
 * random, each with its own routes. Both end up with their longest matches
 * and the pool with consistent counters.
 */
#define CHURN_ROUTES	300
#define CHURN_OPS	40000

struct churn {
	struct tfib f;
	struct route routes[CHURN_ROUTES];
};

static struct churn churns[2];

static int
churn_check(struct churn *c)
{
	static const uint8_t alphabet[] = { 0, 1, 2, 128, 255 };
	uint8_t a[KEY_MAX];
	unsigned int i, b;

	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(c->f.dp, NULL), "check failed");
	for (i = 0; i < 20000; i++) {
		memset(a, 0, sizeof(a));
		for (b = 0; b < c->f.key_len; b++)
			a[b] = alphabet[rnd() % RTE_DIM(alphabet)];
		TEST_ASSERT_EQUAL(tfib_lookup(&c->f, a),
			longest(c->routes, CHURN_ROUTES, a, DEF_NH),
			"lookup differs from the longest match");
	}
	return TEST_SUCCESS;
}

static int
test_shared_pool_churn(void)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = POOL_SIZE,
	};
	struct rte_fib_pool *pool;
	unsigned int i;

	rng = 88172645463325252ULL;
	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	for (i = 0; i < 2; i++) {
		struct churn *c = &churns[i];

		gen_routes(c->routes, CHURN_ROUTES, i == 0 ? 4 : 16);
		TEST_ASSERT_SUCCESS(tfib_create_shared(&c->f, i == 0 ?
			"pctrie_churn4" : "pctrie_churn6", i == 1, 16, pool),
			"FIB create failed");
	}
	for (i = 0; i < CHURN_OPS; i++) {
		struct churn *c = &churns[rnd() % 2];
		struct route *r = &c->routes[rnd() % CHURN_ROUTES];

		if (!r->in) {
			TEST_ASSERT_SUCCESS(tfib_add_route(&c->f, r), "add failed");
			r->in = true;
		} else {
			TEST_ASSERT_SUCCESS(tfib_del_route(&c->f, r), "delete failed");
			r->in = false;
		}
	}

	for (i = 0; i < 2; i++) {
		TEST_ASSERT_SUCCESS(churn_check(&churns[i]), "FIB %u", i);
		tfib_free(&churns[i].f);
	}
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

/*
 * A small universe of prefixes, dense around the byte boundaries: few byte
 * values, among which two that differ in their first bit, lengths right
 * before, at and after each boundary, and the default route.
 */
#define UNIVERSE_MAX	512

/* Add the prefix len of key 10.b1.b2...last to the universe of n prefixes. */
static unsigned int
universe_add(struct route *u, unsigned int n, bool v6, uint8_t len,
	     uint8_t b1, uint8_t b2, uint8_t last)
{
	struct route r = { .len = len, .nh = 1 };
	unsigned int i, bit;

	r.k[0] = 10;
	r.k[1] = b1;
	r.k[2] = b2;
	/* IPv6: the last byte, far below the others */
	r.k[v6 ? 15 : 3] = last;
	for (bit = len; bit < (v6 ? 128u : 32u); bit++)
		r.k[bit / 8] &= ~(0x80 >> (bit % 8));
	for (i = 0; i < n; i++)
		if (u[i].len == r.len && memcmp(u[i].k, r.k, KEY_MAX) == 0)
			return n;
	if (n < UNIVERSE_MAX)
		u[n++] = r;
	return n;
}

static unsigned int
universe(struct route *u, bool v6)
{
	static const uint8_t bytes[] = { 0x00, 0x01, 0x80, 0xff };
	static const uint8_t lens4[] = { 0, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32 };
	static const uint8_t lens6[] = { 0, 8, 9, 15, 16, 17, 23, 24, 25, 64, 65,
		120, 121, 127, 128 };
	const uint8_t *lens = v6 ? lens6 : lens4;
	unsigned int nb_lens = v6 ? RTE_DIM(lens6) : RTE_DIM(lens4);
	unsigned int n = 0, l, a, b, c;

	for (l = 0; l < nb_lens; l++)
		for (a = 0; a < RTE_DIM(bytes); a++)
			for (b = 0; b < RTE_DIM(bytes); b++)
				for (c = 0; c < RTE_DIM(bytes); c++)
					n = universe_add(u, n, v6, lens[l],
						bytes[a], bytes[b], bytes[c]);
	return n;
}

/* The FIB, which writes all its routes, counts its nodes right. */
static int
tfib_count_ok(struct tfib *f)
{
	struct pctrie_check c;

	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f->dp, &c), "check failed");
	return TEST_SUCCESS;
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
	unsigned int n = universe(u, v6), i, j;
	struct tfib f;

	TEST_ASSERT_SUCCESS(tfib_create(&f, __func__, v6, 8, 0, DEF_NH),
		"FIB create failed");
	tfib_write_all(&f);
	for (i = 0; i < n; i++) {
		for (j = 0; j < n; j++) {
			const struct route *first = &u[i], *second = &u[j];

			if (i == j)
				continue;
			TEST_ASSERT_SUCCESS(tfib_add_route(&f, first), "add");
			TEST_ASSERT_SUCCESS(tfib_count_ok(&f), "%u alone", i);
			TEST_ASSERT_SUCCESS(tfib_add_route(&f, second), "add");
			TEST_ASSERT_SUCCESS(tfib_count_ok(&f), "%u then %u", i, j);
			if ((i + j) % 2 == 0) {
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, first), "del");
				TEST_ASSERT_SUCCESS(tfib_count_ok(&f), "%u left", j);
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, second), "del");
			} else {
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, second), "del");
				TEST_ASSERT_SUCCESS(tfib_count_ok(&f), "%u left", i);
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, first), "del");
			}
			TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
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
	struct route set[6];
	unsigned int n = universe(u, v6), round, i, k, size;
	uint8_t first[KEY_MAX], last[KEY_MAX], probe[KEY_MAX];
	struct tfib f, shadow;

	TEST_ASSERT_SUCCESS(tfib_create(&f, "pctrie_sets", v6, 8, 0, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create(&shadow, "pctrie_sets_shadow", v6, 8, 0,
		DEF_NH), "FIB create failed");
	tfib_write_all(&shadow);
	for (round = 0; round < rounds; round++) {
		size = 2 + rnd() % 5;
		for (i = 0; i < size; i++) {
			do {
				set[i] = u[rnd() % n];
				for (k = 0; k < i; k++)
					if (set[k].len == set[i].len &&
							memcmp(set[k].k, set[i].k, KEY_MAX) == 0)
						break;
			} while (k < i);
			set[i].nh = 1 + rnd() % 2;
			set[i].in = false;
		}
		for (i = 0; i < 2 * size; i++) {
			struct route *r = &set[i < size ? i : rnd() % size];

			if (i >= size && rnd() % 2 == 0) {
				/* a next hop change on the way */
				r->nh = 3 - r->nh;
				if (!r->in)
					continue;
			} else if (r->in) {
				TEST_ASSERT_SUCCESS(tfib_del_route(&f, r), "del");
				TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, r), "del");
				r->in = false;
				continue;
			}
			TEST_ASSERT_SUCCESS(tfib_add_route(&f, r), "add");
			TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, r), "add");
			r->in = true;
		}
		TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "round %u", round);
		for (i = 0; i < size; i++) {
			prefix_range(&set[i], f.key_len, first, last);
			for (k = 0; k < 4; k++) {
				memcpy(probe, k < 2 ? first : last, KEY_MAX);
				if (k == 1 && !key_step(probe, f.key_len, -1))
					continue;
				if (k == 3 && !key_step(probe, f.key_len, 1))
					continue;
				TEST_ASSERT_EQUAL(tfib_lookup(&f, probe),
					longest(set, size, probe, DEF_NH),
					"round %u: wrong next hop", round);
			}
		}
		for (i = 0; i < size; i++) {
			if (!set[i].in)
				continue;
			TEST_ASSERT_SUCCESS(tfib_del_route(&f, &set[i]), "del");
			TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, &set[i]), "del");
			TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "round %u",
				round);
		}
		TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
	}
	tfib_free(&f);
	tfib_free(&shadow);
	return TEST_SUCCESS;
}

static int
test_count_sets(void)
{
	rng = 88172645463325252ULL;
	TEST_ASSERT_SUCCESS(count_sets(false, 30000), "IPv4");
	TEST_ASSERT_SUCCESS(count_sets(true, 30000), "IPv6");
	return TEST_SUCCESS;
}

/* The routes of a set, with their next hops, give these lookups. */
static int
lookups_ok(struct tfib *f, const struct route *set, unsigned int n)
{
	uint8_t first[KEY_MAX], last[KEY_MAX], probe[KEY_MAX];
	unsigned int i, k;

	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(f->dp, NULL), "check failed");
	for (i = 0; i < n; i++) {
		prefix_range(&set[i], f->key_len, first, last);
		for (k = 0; k < 4; k++) {
			memcpy(probe, k < 2 ? first : last, KEY_MAX);
			if (k == 1 && !key_step(probe, f->key_len, -1))
				continue;
			if (k == 3 && !key_step(probe, f->key_len, 1))
				continue;
			TEST_ASSERT_EQUAL(tfib_lookup(f, probe),
				longest(set, n, probe, DEF_NH),
				"wrong next hop near route %u", i);
		}
	}
	return TEST_SUCCESS;
}

/*
 * A route with the next hop of its covering route is not written, and shows
 * again when the covering route changes its next hop or goes.
 */
static int
test_hide(void)
{
	struct route set[] = {
		route("20010db8", 32, 1),			/* a */
		route("20010db8aaaa", 48, 1),			/* b, below a */
		route("20010db8aaaabbbb", 64, 1),		/* c, below b */
		route("20010db8aaaabbbb0000000000000001", 128, 2), /* d, below c */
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
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 2), "d shown below a");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "all in");

	/* b changes: c (same next hop as before) shows, b shows */
	b->nh = 3;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, b), "change b");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "b changed");
	/* b back: hidden again, c too */
	b->nh = 1;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, b), "change b back");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 2), "b and c hidden again");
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
	TEST_ASSERT_SUCCESS(tfib_create(&shadow, "pctrie_many_shadow", false, 16, 0,
		DEF_NH), "FIB create failed");
	tfib_write_all(&shadow);
	/* host routes in two root slots: a group for each, a skip per host */
	for (i = 1; i <= n; i++) {
		snprintf(hex, sizeof(hex), "0a%02x%02x01", 1 + i / 256, i % 256);
		set[i] = route(hex, 32, 1 + i % 3);
		set[i].in = true;
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, &set[i]), "add");
		TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, &set[i]), "add");
	}
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 2, n), "hosts alone");

	*cover = route("0a", 8, 0);
	cover->in = true;
	for (step = 0; step < 4; step++) {
		/* added with next hop 1, then changed to 2, 3 and 1 again */
		cover->nh = 1 + step % 3;
		TEST_ASSERT_SUCCESS(tfib_add_route(&f, cover), "step %u", step);
		TEST_ASSERT_SUCCESS(tfib_add_route(&shadow, cover), "step %u", step);
		TEST_ASSERT_SUCCESS(tfib_expect(&f, 2, n - n / 3),
			"step %u: a third of the hosts hidden", step);
		TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "step %u", step);
		TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "step %u", step);
	}
	cover->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, cover), "del");
	TEST_ASSERT_SUCCESS(tfib_del_route(&shadow, cover), "del");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 2, n), "all the hosts shown again");
	TEST_ASSERT_SUCCESS(lookups_ok(&f, set, RTE_DIM(set)), "cover deleted");
	TEST_ASSERT_SUCCESS(tfib_match_shadow(&f, &shadow), "cover deleted");

	tfib_free(&f);
	tfib_free(&shadow);
	return TEST_SUCCESS;
}

/*
 * The pool tells the memory it keeps for all the routes: a route that is not
 * written adds to it and not to the memory in use.
 */
static int
test_pool_reserved(void)
{
	struct rte_fib_pool_conf conf = { .type = RTE_FIB_POOL_PCTRIE };
	struct route cover = route("20010db8", 32, 1);
	const struct route below = route("20010db8aaaa", 48, 1);
	struct rte_fib_pool_stats stats, one, two;
	struct rte_fib_pool *pool;
	struct tfib f;

	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &conf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&f, __func__, true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &stats), "stats failed");
	TEST_ASSERT_EQUAL(stats.reserved, 0, "memory kept for no route");

	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &cover), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &one), "stats failed");
	TEST_ASSERT_EQUAL(one.used, sizeof(struct pctrie_skip), "one skip in use");
	TEST_ASSERT(one.reserved >= one.used && one.size >= one.reserved,
		"%zu bytes in use, %zu kept, %zu taken", one.used, one.reserved,
		one.size);

	/* hidden: one more skip is kept, none is used */
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &below), "add failed");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &two), "stats failed");
	TEST_ASSERT_EQUAL(two.used, one.used, "a hidden route uses memory");
	TEST_ASSERT_EQUAL(two.reserved, one.reserved + sizeof(struct pctrie_skip),
		"%zu bytes kept, %zu before the hidden route", two.reserved,
		one.reserved);

	/* shown: the skip kept for it is used */
	cover.nh = 3;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &cover), "change failed");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &stats), "stats failed");
	TEST_ASSERT_EQUAL(stats.used, 2 * sizeof(struct pctrie_skip), "two skips in use");
	TEST_ASSERT_EQUAL(stats.reserved, two.reserved, "memory kept changed");

	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &below), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &cover), "delete failed");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &stats), "stats failed");
	TEST_ASSERT(stats.used == 0 && stats.reserved == 0,
		"%zu bytes in use, %zu kept for no route", stats.used, stats.reserved);
	tfib_free(&f);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

/* Routes no longer than the root take no node: the pool takes no memory. */
static int
test_short_routes(void)
{
	struct rte_fib_pool_conf conf = { .type = RTE_FIB_POOL_PCTRIE };
	const struct route r8 = route("0a", 8, 1);
	const struct route r16 = route("0a01", 16, 2);
	struct rte_fib_pool_stats stats;
	struct rte_fib_pool *pool;
	uint8_t a[KEY_MAX] = { 10, 1, 2, 3 };
	struct tfib f;

	pool = rte_fib_pool_create(__func__, SOCKET_ID_ANY, &conf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&f, __func__, false, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r8), "add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&f, &r16), "add failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, a), 2, "wrong next hop");
	TEST_ASSERT_SUCCESS(rte_fib_pool_get_stats(pool, &stats), "stats failed");
	TEST_ASSERT_EQUAL(stats.size, 0, "%zu bytes taken for no node", stats.size);
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r16), "delete failed");
	TEST_ASSERT_EQUAL(tfib_lookup(&f, a), 1, "wrong next hop");
	TEST_ASSERT_SUCCESS(tfib_del_route(&f, &r8), "delete failed");
	TEST_ASSERT_SUCCESS(tfib_expect(&f, 0, 0), "empty");
	tfib_free(&f);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

/* A default route hides the routes of its next hop like any other route. */
static int
test_hide_default(void)
{
	struct route set6[] = {
		route("", 0, 1),					/* a */
		route("20010db8", 32, 1),				/* b */
		route("20010db80001", 48, 2),				/* c, below b */
		route("20010db8000000000000000000000001", 128, 1),	/* d, below b */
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
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 2), "b shown");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "a changed");
	/* and back: b hides again */
	a->nh = 1;
	TEST_ASSERT_SUCCESS(tfib_add_route(&f6, a), "change a back");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 1), "b hidden again");
	TEST_ASSERT_SUCCESS(lookups_ok(&f6, set6, RTE_DIM(set6)), "a back");
	/* the default route goes: b shows, below nothing */
	a->in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f6, a), "del a");
	TEST_ASSERT_SUCCESS(tfib_expect(&f6, 0, 2), "b shown");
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
	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 0, 1), "IPv4 /16 shown");
	TEST_ASSERT_SUCCESS(lookups_ok(&f4, set4, RTE_DIM(set4)), "IPv4 changed");
	set4[0].in = false;
	TEST_ASSERT_SUCCESS(tfib_del_route(&f4, &set4[0]), "del 0/0");
	TEST_ASSERT_SUCCESS(tfib_expect(&f4, 0, 1), "IPv4 /16 still shown");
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
 * A pool that is full of the nodes owned for hidden routes: showing them all,
 * by a next hop change or a delete of their covering route, still succeeds,
 * also when another FIB of the pool took every other node.
 */
static int
hidden_routes(struct tfib *f, unsigned int n, bool add, unsigned int *added)
{
	uint8_t k[KEY_MAX];
	unsigned int i;
	int ret;

	key(k, "20010db8000000000000000000000001");
	for (i = 0; i < n; i++) {
		k[4] = i >> 8;
		k[5] = i;
		if (add) {
			ret = tfib_add(f, k, 128, 1);
			if (ret == -ENOSPC && added != NULL)
				break;
			TEST_ASSERT_SUCCESS(ret, "add %u failed", i);
		} else {
			TEST_ASSERT_SUCCESS(tfib_del(f, k, 128), "delete %u failed", i);
		}
	}
	if (added != NULL)
		*added = i;
	return TEST_SUCCESS;
}

static int
hidden_probe(struct tfib *f, unsigned int n, uint64_t expect)
{
	uint8_t k[KEY_MAX];
	unsigned int i;

	key(k, "20010db8000000000000000000000001");
	for (i = 0; i < n; i++) {
		k[4] = i >> 8;
		k[5] = i;
		TEST_ASSERT_EQUAL(tfib_lookup(f, k), expect, "route %u", i);
	}
	return TEST_SUCCESS;
}

/* cover_skips: the skips of the table when the routes below cover are hidden */
static int
hide_full_pool(const struct route *cover, uint64_t cover_skips)
{
	struct rte_fib_pool_conf pconf = {
		.type = RTE_FIB_POOL_PCTRIE,
		.max_size = 4 * PCTRIE_CHUNK_SIZE,
	};
	uint8_t other[KEY_MAX];
	struct rte_fib_pool *pool;
	unsigned int n, lone;
	struct tfib a, b;

	pool = rte_fib_pool_create("pctrie_hfull", SOCKET_ID_ANY, &pconf);
	TEST_ASSERT_NOT_NULL(pool, "pool create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&a, "pctrie_hfull_a", true, 16, pool),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_shared(&b, "pctrie_hfull_b", true, 16, pool),
		"FIB create failed");

	/* hidden /128 below cover, until the pool refuses */
	TEST_ASSERT_SUCCESS(tfib_add_route(&a, cover), "add");
	TEST_ASSERT_SUCCESS(hidden_routes(&a, 100000, true, &n), "fill");
	TEST_ASSERT(n > 100, "%u hidden routes only", n);
	TEST_ASSERT_SUCCESS(tfib_expect(&a, 0, cover_skips), "only cover written");
	/* b takes what is left */
	key(other, "30010db8000000000000000000000001");
	for (lone = 0; lone < 100000; lone++) {
		other[2] = lone >> 8;
		other[3] = lone;
		if (tfib_add(&b, other, 128, 5) != 0)
			break;
	}

	/* cover changes next hop: all its routes show */
	TEST_ASSERT_SUCCESS(tfib_add(&a, cover->k, cover->len, 2), "change refused");
	TEST_ASSERT_SUCCESS(hidden_probe(&a, n, 1), "shown");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(a.dp, NULL), "check failed");
	/* back: hidden again */
	TEST_ASSERT_SUCCESS(tfib_add(&a, cover->k, cover->len, 1), "change refused");
	TEST_ASSERT_SUCCESS(tfib_expect(&a, 0, cover_skips), "hidden again");
	TEST_ASSERT_SUCCESS(hidden_probe(&a, n, 1), "hidden");
	/* cover goes: all its routes show */
	TEST_ASSERT_SUCCESS(tfib_del(&a, cover->k, cover->len), "delete refused");
	TEST_ASSERT_SUCCESS(hidden_probe(&a, n, 1), "shown");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(a.dp, NULL), "check failed");

	TEST_ASSERT_SUCCESS(hidden_routes(&a, n, false, NULL), "delete");
	tfib_free(&a);
	tfib_free(&b);
	rte_fib_pool_free(pool);
	return TEST_SUCCESS;
}

static int
test_hide_full_pool(void)
{
	const struct route cover32 = route("20010db8", 32, 1);
	const struct route cover0 = route("", 0, 1);

	TEST_ASSERT_SUCCESS(hide_full_pool(&cover32, 1), "below a /32");
	TEST_ASSERT_SUCCESS(hide_full_pool(&cover0, 0), "below the default route");
	return TEST_SUCCESS;
}

/*
 * A reader looks up a route whose covering route changes its next hop, goes
 * and comes back: the route is shown and hidden under its feet, and the
 * reader must always find its next hop.
 */
static struct tfib hide_fib;
static struct rte_rcu_qsbr *hide_qs;
static RTE_ATOMIC(bool) hide_stop;
static RTE_ATOMIC(uint64_t) hide_errors;
static RTE_ATOMIC(uint64_t) hide_lookups;

static int
hide_reader_main(void *arg)
{
	struct rte_ipv6_addr probe[3];
	uint64_t nh[3];

	RTE_SET_USED(arg);
	key(probe[0].a, "20010db81111222233330000");
	key(probe[1].a, "20010db8111122223333ffffffffffff");
	key(probe[2].a, "20010db8111122223333000000000001");
	rte_rcu_qsbr_thread_register(hide_qs, 0);
	rte_rcu_qsbr_thread_online(hide_qs, 0);
	while (!rte_atomic_load_explicit(&hide_stop, rte_memory_order_relaxed)) {
		rte_fib6_lookup_bulk(hide_fib.fib, probe, nh, 3);
		if (nh[0] != 1 || nh[1] != 1 || nh[2] != 1)
			rte_atomic_fetch_add_explicit(&hide_errors, 1,
				rte_memory_order_relaxed);
		rte_atomic_fetch_add_explicit(&hide_lookups, 1,
			rte_memory_order_relaxed);
		rte_rcu_qsbr_quiescent(hide_qs, 0);
	}
	rte_rcu_qsbr_thread_offline(hide_qs, 0);
	rte_rcu_qsbr_thread_unregister(hide_qs, 0);
	return 0;
}

static int
test_hide_reader(void)
{
	const struct route stable = route("20010db8111122223333", 80, 1);
	struct route covers[] = {
		route("20010db81111", 48, 1),
		route("20010db811112222", 64, 1),
		route("20010db8", 32, 1),
	};
	struct rte_fib6_rcu_config rcu = { .mode = RTE_FIB6_QSBR_MODE_DQ };
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	unsigned int i;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}
	hide_qs = qs_create();
	TEST_ASSERT_NOT_NULL(hide_qs, "no memory");
	rcu.v = hide_qs;
	TEST_ASSERT_SUCCESS(tfib_create(&hide_fib, __func__, true, 16, 0, DEF_NH),
		"FIB create failed");
	TEST_ASSERT_SUCCESS(rte_fib6_rcu_qsbr_add(hide_fib.fib, &rcu),
		"RCU add failed");
	TEST_ASSERT_SUCCESS(tfib_add_route(&hide_fib, &stable), "add failed");

	rte_atomic_store_explicit(&hide_stop, false, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&hide_errors, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&hide_lookups, 0, rte_memory_order_relaxed);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(hide_reader_main, NULL, worker),
		"reader launch failed");

	rng = 88172645463325252ULL;
	for (i = 0; i < 30000; i++) {
		struct route *r = &covers[rnd() % RTE_DIM(covers)];

		if (!r->in) {
			r->nh = 1 + rnd() % 2;
			TEST_ASSERT_SUCCESS(tfib_add_route(&hide_fib, r), "add failed");
			r->in = true;
		} else if (rnd() % 2 == 0) {
			r->nh = 3 - r->nh;
			TEST_ASSERT_SUCCESS(tfib_add_route(&hide_fib, r), "change failed");
		} else {
			TEST_ASSERT_SUCCESS(tfib_del_route(&hide_fib, r), "delete failed");
			r->in = false;
		}
	}
	rte_atomic_store_explicit(&hide_stop, true, rte_memory_order_relaxed);
	rte_eal_wait_lcore(worker);

	TEST_ASSERT(rte_atomic_load_explicit(&hide_lookups,
		rte_memory_order_relaxed) > 0, "the reader did not run");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&hide_errors,
		rte_memory_order_relaxed), 0, "the reader got a wrong next hop");
	TEST_ASSERT_SUCCESS(rte_fib_pctrie_check(hide_fib.dp, NULL), "check failed");
	tfib_free(&hide_fib);
	rte_free(hide_qs);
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
		TEST_CASE(test_siblings),
		TEST_CASE(test_next_hop_change),
		TEST_CASE(test_network_order),
		TEST_CASE(test_bulk),
		TEST_CASE(test_full_pool),
		TEST_CASE(test_full_pool_groups),
		TEST_CASE(test_rcu),
		TEST_CASE(test_rcu_sync),
		TEST_CASE(test_rcu_pool_exhausted),
		TEST_CASE(test_rcu_reader),
		TEST_CASE(test_defaults),
		TEST_CASE(test_pool_invalid),
		TEST_CASE(test_pool_grow),
		TEST_CASE(test_pool_shrink),
		TEST_CASE(test_pool_shrink_rcu),
		TEST_CASE(test_shared_pool),
		TEST_CASE(test_shared_pool_full),
		TEST_CASE(test_shared_pool_rcu),
		TEST_CASE(test_shared_pool_exhausted_rcu),
		TEST_CASE(test_shared_pool_wait_other),
		TEST_CASE(test_shared_pool_churn),
		TEST_CASE(test_hide),
		TEST_CASE(test_hide_default),
		TEST_CASE(test_short_routes),
		TEST_CASE(test_pool_reserved),
		TEST_CASE(test_hide_many),
		TEST_CASE(test_hide_full_pool),
		TEST_CASE(test_hide_reader),
		TEST_CASE(test_group_lookup),
		TEST_CASE(test_group_invalid),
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
