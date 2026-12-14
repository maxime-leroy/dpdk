/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_errno.h>
#include <rte_fib.h>
#include <rte_fib6.h>
#include <rte_fib_pctrie.h>
#include <rte_ip.h>
#include <rte_ip6.h>

#include "pctrie.h"
#include "test.h"

#define KEY_MAX         RTE_IPV6_ADDR_SIZE
#define DEF_NH          7
/* Addresses of a bulk lookup: more than its prefetch distance. */
#define BULK_PROBES     40
/* What a lookup must leave after the next hops it writes. */
#define GUARD_BYTE      0xa5
#define GUARD_WORD      (UINT64_C(0x0101010101010101) * GUARD_BYTE)
#define POOL_SIZE       (64 * 1024)     /* kB */

/* A FIB of either family behind one set of helpers. */
struct tfib {
	bool v6;
	void *fib;
	void *dp;
};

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

static int
test_invalid(void)
{
	struct rte_fib_pctrie_conf pconf = { .max_size = RTE_FIB_PCTRIE_MIN_SIZE - 1 };
	struct tfib f;

	TEST_ASSERT(tfib_refused(&pconf, DEF_NH), "FIB created with too small a pool");
	pconf.max_size = POOL_SIZE;
	pconf.flags = 1;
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
	TEST_ASSERT_EQUAL(rte_fib_select_lookup(f.fib,
						RTE_FIB_LOOKUP_DIR24_8_SCALAR_MACRO), -EINVAL,
			  "DIR24_8 lookup selected");
	TEST_ASSERT_SUCCESS(rte_fib_select_lookup(f.fib, RTE_FIB_LOOKUP_DEFAULT),
			    "default lookup refused");
	tfib_free(&f);

	return TEST_SUCCESS;
}

/* A bulk lookup of any size writes all its next hops and no more. */
static int
test_bulk(void)
{
	struct rte_ipv6_addr a6[BULK_PROBES];
	uint64_t nh[BULK_PROBES + 1];
	uint32_t ip4[BULK_PROBES];
	struct tfib f4, f6;
	unsigned int n, i;

	TEST_ASSERT_SUCCESS(tfib_create(&f4, "pctrie_bulk4", false, 24, POOL_SIZE,
					DEF_NH), "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create(&f6, "pctrie_bulk6", true, 16, POOL_SIZE,
					DEF_NH), "FIB create failed");
	for (i = 0; i < RTE_DIM(ip4); i++) {
		ip4[i] = RTE_IPV4(10 + i % 2, i, i, i);
		memset(a6[i].a, i, sizeof(a6[i].a));
	}

	for (n = 0; n <= RTE_DIM(ip4); n++) {
		memset(nh, GUARD_BYTE, sizeof(nh));
		rte_fib_lookup_bulk(f4.fib, ip4, nh, n);
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(nh[i], DEF_NH, "IPv4 address %u of %u", i, n);
		TEST_ASSERT_EQUAL(nh[n], GUARD_WORD,
				  "IPv4 bulk of %u wrote too far", n);
		memset(nh, GUARD_BYTE, sizeof(nh));
		rte_fib6_lookup_bulk(f6.fib, a6, nh, n);
		for (i = 0; i < n; i++)
			TEST_ASSERT_EQUAL(nh[i], DEF_NH, "IPv6 address %u of %u", i, n);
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
	const uint8_t key[KEY_MAX] = { 10, 0, 1, 1 };
	struct rte_ipv6_addr a;
	struct tfib f4, f6;

	TEST_ASSERT_SUCCESS(tfib_create_conf(&f4, "pctrie_def4", false, NULL, DEF_NH),
			    "FIB create failed");
	TEST_ASSERT_SUCCESS(tfib_create_conf(&f6, "pctrie_def6", true, NULL, DEF_NH),
			    "FIB6 create failed");
	TEST_ASSERT_EQUAL(((struct pctrie_tbl *)f4.dp)->root_bits, 24, "IPv4 root");
	TEST_ASSERT_EQUAL(((struct pctrie_tbl *)f6.dp)->root_bits, 24, "IPv6 root");
	TEST_ASSERT_EQUAL(tfib_lookup(&f4, key), DEF_NH, "IPv4 lookup");
	TEST_ASSERT_EQUAL(tfib_lookup(&f6, key), DEF_NH, "IPv6 lookup");

	/* a table takes no route */
	memcpy(a.a, key, sizeof(a.a));
	TEST_ASSERT_EQUAL(rte_fib_add(f4.fib, to_ip4(key), 8, 1), -EINVAL, "IPv4 add");
	TEST_ASSERT_EQUAL(rte_fib_delete(f4.fib, to_ip4(key), 8), -EINVAL, "IPv4 delete");
	TEST_ASSERT_EQUAL(rte_fib6_add(f6.fib, &a, 8, 1), -EINVAL, "IPv6 add");
	TEST_ASSERT_EQUAL(rte_fib6_delete(f6.fib, &a, 8), -EINVAL, "IPv6 delete");
	TEST_ASSERT_EQUAL(tfib_lookup(&f4, key), DEF_NH, "IPv4 lookup after an add");
	tfib_free(&f4);
	tfib_free(&f6);

	return TEST_SUCCESS;
}

static struct unit_test_suite fib_pctrie_tests = {
	.suite_name = "fib pctrie autotest",
	.setup = NULL,
	.teardown = NULL,
	.unit_test_cases = {
		TEST_CASE(test_invalid),
		TEST_CASE(test_bulk),
		TEST_CASE(test_defaults),
		TEST_CASES_END()
	}
};

static int
test_fib_pctrie(void)
{
	return unit_test_suite_runner(&fib_pctrie_tests);
}

REGISTER_FAST_TEST(fib_pctrie_autotest, NOHUGE_OK, ASAN_OK, test_fib_pctrie);
