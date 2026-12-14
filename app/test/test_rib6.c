/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2018 Vladimir Medvedkin <medvedkinv@gmail.com>
 * Copyright(c) 2019 Intel Corporation
 */

#define ALLOW_INTERNAL_API

#include <limits.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <rte_ip6.h>
#include <rte_rib6.h>

#include "rib6_internal.h"

#include "test.h"

typedef int32_t (*rte_rib6_test)(void);

static int32_t test_create_invalid(void);
static int32_t test_multiple_create(void);
static int32_t test_free_null(void);
static int32_t test_insert_invalid(void);
static int32_t test_get_fn(void);
static int32_t test_basic(void);
static int32_t test_tree_traversal(void);

#define MAX_DEPTH 128
#define MAX_RULES (1 << 22)
/* more than the nodes of test_get_below: its routes and their branches */
#define BELOW_MAX_NODES 16

/*
 * Check that rte_rib6_create fails gracefully for incorrect user input
 * arguments
 */
int32_t
test_create_invalid(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_conf config;

	config.max_nodes = MAX_RULES;
	config.ext_sz = 0;

	/* rte_rib6_create: rib name == NULL */
	rib = rte_rib6_create(NULL, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib == NULL,
		"Call succeeded with invalid parameters\n");

	/* rte_rib6_create: config == NULL */
	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, NULL);
	RTE_TEST_ASSERT(rib == NULL,
		"Call succeeded with invalid parameters\n");

	/* socket_id < -1 is invalid */
	rib = rte_rib6_create(__func__, -2, &config);
	RTE_TEST_ASSERT(rib == NULL,
		"Call succeeded with invalid parameters\n");

	/* rte_rib6_create: max_nodes = 0 */
	config.max_nodes = 0;
	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib == NULL,
		"Call succeeded with invalid parameters\n");
	config.max_nodes = MAX_RULES;

	return TEST_SUCCESS;
}

/*
 * Create rib table then delete rib table 10 times
 * Use a slightly different rules size each time
 */
int32_t
test_multiple_create(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_conf config;
	int32_t i;

	config.ext_sz = 0;

	for (i = 0; i < 100; i++) {
		config.max_nodes = MAX_RULES - i;
		rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
		RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");
		rte_rib6_free(rib);
	}
	/* Can not test free so return success */
	return TEST_SUCCESS;
}

/*
 * Call rte_rib6_free for NULL pointer user input. Note: free has no return and
 * therefore it is impossible to check for failure but this test is added to
 * increase function coverage metrics and to validate that freeing null does
 * not crash.
 */
int32_t
test_free_null(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_conf config;

	config.max_nodes = MAX_RULES;
	config.ext_sz = 0;

	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");

	rte_rib6_free(rib);
	rte_rib6_free(NULL);
	return TEST_SUCCESS;
}

/*
 * Check that rte_rib6_insert fails gracefully
 * for incorrect user input arguments
 */
int32_t
test_insert_invalid(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_node *node, *node1;
	struct rte_rib6_conf config;
	struct rte_ipv6_addr ip = {0};
	uint8_t depth = 24;

	config.max_nodes = MAX_RULES;
	config.ext_sz = 0;

	/* rte_rib6_insert: rib == NULL */
	node = rte_rib6_insert(NULL, &ip, depth);
	RTE_TEST_ASSERT(node == NULL,
		"Call succeeded with invalid parameters\n");

	/*Create valid rib to use in rest of test. */
	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");

	/* rte_rib6_insert: depth > MAX_DEPTH */
	node = rte_rib6_insert(rib, &ip, MAX_DEPTH + 1);
	RTE_TEST_ASSERT(node == NULL,
		"Call succeeded with invalid parameters\n");

	/* insert the same ip/depth twice*/
	node = rte_rib6_insert(rib, &ip, depth);
	RTE_TEST_ASSERT(node != NULL, "Failed to insert rule\n");
	node1 = rte_rib6_insert(rib, &ip, depth);
	RTE_TEST_ASSERT(node1 == NULL,
		"Call succeeded with invalid parameters\n");

	rte_rib6_free(rib);

	return TEST_SUCCESS;
}

/*
 * Call rte_rib6_node access functions with incorrect input.
 * After call rte_rib6_node access functions with correct args
 * and check the return values for correctness
 */
int32_t
test_get_fn(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_node *node;
	struct rte_rib6_conf config;
	void *ext;
	struct rte_ipv6_addr ip = RTE_IPV6(0xc000, 0x0200, 0, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr ip_ret;
	uint64_t nh_set = 10;
	uint64_t nh_ret;
	uint8_t depth = 24;
	uint8_t depth_ret;
	int ret;

	config.max_nodes = MAX_RULES;
	config.ext_sz = 0;

	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");

	node = rte_rib6_insert(rib, &ip, depth);
	RTE_TEST_ASSERT(node != NULL, "Failed to insert rule\n");

	/* test rte_rib6_get_ip() with incorrect args */
	ret = rte_rib6_get_ip(NULL, &ip_ret);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");
	ret = rte_rib6_get_ip(node, NULL);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");

	/* test rte_rib6_get_depth() with incorrect args */
	ret = rte_rib6_get_depth(NULL, &depth_ret);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");
	ret = rte_rib6_get_depth(node, NULL);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");

	/* test rte_rib6_set_nh() with incorrect args */
	ret = rte_rib6_set_nh(NULL, nh_set);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");

	/* test rte_rib6_get_nh() with incorrect args */
	ret = rte_rib6_get_nh(NULL, &nh_ret);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");
	ret = rte_rib6_get_nh(node, NULL);
	RTE_TEST_ASSERT(ret < 0,
		"Call succeeded with invalid parameters\n");

	/* test rte_rib6_get_ext() with incorrect args */
	ext = rte_rib6_get_ext(NULL);
	RTE_TEST_ASSERT(ext == NULL,
		"Call succeeded with invalid parameters\n");

	/* check the return values */
	ret = rte_rib6_get_ip(node, &ip_ret);
	RTE_TEST_ASSERT((ret == 0) && (rte_ipv6_addr_eq(&ip_ret, &ip)),
		"Failed to get proper node ip\n");
	ret = rte_rib6_get_depth(node, &depth_ret);
	RTE_TEST_ASSERT((ret == 0) && (depth_ret == depth),
		"Failed to get proper node depth\n");
	ret = rte_rib6_set_nh(node, nh_set);
	RTE_TEST_ASSERT(ret == 0,
		"Failed to set rte_rib_node nexthop\n");
	ret = rte_rib6_get_nh(node, &nh_ret);
	RTE_TEST_ASSERT((ret == 0) && (nh_ret == nh_set),
		"Failed to get proper nexthop\n");

	rte_rib6_free(rib);

	return TEST_SUCCESS;
}

/*
 * Call insert, lookup/lookup_exact and delete for a single rule
 */
int32_t
test_basic(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_node *node;
	struct rte_rib6_conf config;

	struct rte_ipv6_addr ip = RTE_IPV6(0xc000, 0x0200, 0, 0, 0, 0, 0, 0);
	uint64_t next_hop_add = 10;
	uint64_t next_hop_return;
	uint8_t depth = 24;
	uint32_t status = 0;

	config.max_nodes = MAX_RULES;
	config.ext_sz = 0;

	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");

	node = rte_rib6_insert(rib, &ip, depth);
	RTE_TEST_ASSERT(node != NULL, "Failed to insert rule\n");

	status = rte_rib6_set_nh(node, next_hop_add);
	RTE_TEST_ASSERT(status == 0,
		"Failed to set rte_rib_node field\n");

	node = rte_rib6_lookup(rib, &ip);
	RTE_TEST_ASSERT(node != NULL, "Failed to lookup\n");

	status = rte_rib6_get_nh(node, &next_hop_return);
	RTE_TEST_ASSERT((status == 0) && (next_hop_add == next_hop_return),
		"Failed to get proper nexthop\n");

	node = rte_rib6_lookup_exact(rib, &ip, depth);
	RTE_TEST_ASSERT(node != NULL,
		"Failed to lookup\n");

	status = rte_rib6_get_nh(node, &next_hop_return);
	RTE_TEST_ASSERT((status == 0) && (next_hop_add == next_hop_return),
		"Failed to get proper nexthop\n");

	rte_rib6_remove(rib, &ip, depth);

	node = rte_rib6_lookup(rib, &ip);
	RTE_TEST_ASSERT(node == NULL,
		"Lookup returns non existent rule\n");
	node = rte_rib6_lookup_exact(rib, &ip, depth);
	RTE_TEST_ASSERT(node == NULL,
		"Lookup returns non existent rule\n");

	rte_rib6_free(rib);

	return TEST_SUCCESS;
}

int32_t
test_tree_traversal(void)
{
	struct rte_rib6 *rib = NULL;
	struct rte_rib6_node *node;
	struct rte_rib6_conf config;

	struct rte_ipv6_addr ip = RTE_IPV6(0x0a00, 0x0282, 0, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr ip1 = RTE_IPV6(0x0a00, 0x0200, 0, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr ip2 = RTE_IPV6(0x0a00, 0x0282, 0, 0, 0, 0, 0, 0x0050);
	uint8_t depth = 126;

	config.max_nodes = MAX_RULES;
	config.ext_sz = 0;

	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");

	node = rte_rib6_insert(rib, &ip1, depth);
	RTE_TEST_ASSERT(node != NULL, "Failed to insert rule\n");
	node = rte_rib6_insert(rib, &ip2, depth);
	RTE_TEST_ASSERT(node != NULL, "Failed to insert rule\n");

	node = NULL;
	node = rte_rib6_get_nxt(rib, &ip, 32, node, RTE_RIB6_GET_NXT_ALL);
	RTE_TEST_ASSERT(node != NULL, "Failed to get rib_node\n");

	rte_rib6_free(rib);

	return TEST_SUCCESS;
}

/* What the RIB tells about the one prefix ip/depth. */
static struct rte_rib6_below
below_one(const struct rte_rib6 *rib, const struct rte_ipv6_addr *ip, uint8_t depth)
{
	struct rte_rib6_below below;

	rte_rib6_get_below_path(rib, ip, depth, 1, 1, &below);
	return below;
}

/* One walk of the tree for every prefix of an address tells what one walk for each tells. */
static int32_t
below_path_ok(struct rte_rib6 *rib, const struct rte_ipv6_addr *ip)
{
	struct rte_rib6_below all[MAX_DEPTH + 1], bytes[MAX_DEPTH / CHAR_BIT];
	struct rte_rib6_below one;
	unsigned int depth, i;

	rte_rib6_get_below_path(rib, ip, 0, 1, RTE_DIM(all), all);
	for (depth = 0; depth < RTE_DIM(all); depth++) {
		one = below_one(rib, ip, depth);
		RTE_TEST_ASSERT(all[depth].depth == one.depth &&
				(one.depth == RIB_BELOW_NONE ||
				 rte_ipv6_addr_eq(&all[depth].ip, &one.ip)),
				"prefix of %u bits: not the answer of one walk\n", depth);
	}

	/* a byte at a time */
	rte_rib6_get_below_path(rib, ip, CHAR_BIT, CHAR_BIT, RTE_DIM(bytes), bytes);
	for (i = 0; i < RTE_DIM(bytes); i++) {
		depth = CHAR_BIT * (i + 1);
		RTE_TEST_ASSERT(bytes[i].depth == all[depth].depth &&
				(bytes[i].depth == RIB_BELOW_NONE ||
				 rte_ipv6_addr_eq(&bytes[i].ip, &all[depth].ip)),
				"prefix of %u bits: differs with a step of 8\n", depth);
	}

	return TEST_SUCCESS;
}

static int32_t
below_paths_ok(struct rte_rib6 *rib)
{
	static const struct rte_ipv6_addr ips[] = {
		RTE_IPV6(0x2001, 0xdb8, 0x0200, 0, 0, 0, 0, 1),
		RTE_IPV6(0x2001, 0xdb8, 0x0200, 0, 0, 0, 0, 2),
		RTE_IPV6(0x2001, 0xdb8, 0x8200, 0, 0, 0, 0, 0),
		RTE_IPV6(0x2001, 0xdb8, 0x4000, 0, 0, 0, 0, 0),
		RTE_IPV6(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0),
		RTE_IPV6(0x3000, 0, 0, 0, 0, 0, 0, 0),
		RTE_IPV6(0, 0, 0, 0, 0, 0, 0, 0),
	};
	unsigned int i;

	for (i = 0; i < RTE_DIM(ips); i++)
		RTE_TEST_ASSERT(below_path_ok(rib, &ips[i]) == TEST_SUCCESS,
				"address %u\n", i);
	return TEST_SUCCESS;
}

/*
 * The common prefix of the routes strictly longer than a prefix, within it:
 * the depth of a single route, of a route above others, of a branch.
 */
static int32_t
test_get_below(void)
{
	struct rte_ipv6_addr host = RTE_IPV6(0x2001, 0xdb8, 0x0200, 0, 0, 0, 0, 1);
	struct rte_ipv6_addr a = RTE_IPV6(0x2001, 0xdb8, 0x0200, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr b = RTE_IPV6(0x2001, 0xdb8, 0x8200, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr p32 = RTE_IPV6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr p8 = RTE_IPV6(0x2000, 0, 0, 0, 0, 0, 0, 0);
	struct rte_rib6_conf config = { .max_nodes = BELOW_MAX_NODES };
	struct rte_rib6_below below;
	struct rte_rib6 *rib;

	rib = rte_rib6_create(__func__, SOCKET_ID_ANY, &config);
	RTE_TEST_ASSERT(rib != NULL, "Failed to create RIB\n");
	RTE_TEST_ASSERT(below_one(rib, &p8, 8).depth == RIB_BELOW_NONE, "empty RIB\n");

	RTE_TEST_ASSERT(rte_rib6_insert(rib, &p32, 32) != NULL, "insert\n");
	below = below_one(rib, &p8, 8);
	RTE_TEST_ASSERT(below.depth == 32 && rte_ipv6_addr_eq(&below.ip, &p32),
			"one route below\n");
	RTE_TEST_ASSERT(below_one(rib, &p32, 32).depth == RIB_BELOW_NONE,
			"the route itself is not strictly longer\n");
	RTE_TEST_ASSERT(below_one(rib, &b, 40).depth == RIB_BELOW_NONE,
			"no route within another prefix\n");

	/* two /48 below the /32 that differ in bit 33 */
	RTE_TEST_ASSERT(rte_rib6_insert(rib, &a, 48) != NULL, "insert\n");
	below = below_one(rib, &p32, 32);
	RTE_TEST_ASSERT(below.depth == 48 && rte_ipv6_addr_eq(&below.ip, &a),
			"one route below a route\n");
	RTE_TEST_ASSERT(rte_rib6_insert(rib, &b, 48) != NULL, "insert\n");
	RTE_TEST_ASSERT(below_one(rib, &p32, 32).depth == 32, "routes on both sides\n");
	RTE_TEST_ASSERT(below_one(rib, &p8, 8).depth == 32, "route above others\n");
	RTE_TEST_ASSERT(below_paths_ok(rib) == TEST_SUCCESS, "route above others\n");

	/* without the /32, a branch node sits at 32 bits */
	rte_rib6_remove(rib, &p32, 32);
	RTE_TEST_ASSERT(below_one(rib, &p32, 32).depth == 32, "branch at the prefix\n");
	RTE_TEST_ASSERT(below_one(rib, &p8, 8).depth == 32, "branch below the prefix\n");
	RTE_TEST_ASSERT(rte_rib6_insert(rib, &host, 128) != NULL, "insert\n");
	below = below_one(rib, &a, 48);
	RTE_TEST_ASSERT(below.depth == 128 && rte_ipv6_addr_eq(&below.ip, &host),
			"host below a route\n");
	RTE_TEST_ASSERT(below_one(rib, &host, 128).depth == RIB_BELOW_NONE,
			"nothing below a host\n");
	RTE_TEST_ASSERT(below_paths_ok(rib) == TEST_SUCCESS, "branch and host\n");

	rte_rib6_free(rib);

	return TEST_SUCCESS;
}

static struct unit_test_suite rib6_tests = {
	.suite_name = "rib6 autotest",
	.setup = NULL,
	.teardown = NULL,
	.unit_test_cases = {
		TEST_CASE(test_create_invalid),
		TEST_CASE(test_free_null),
		TEST_CASE(test_insert_invalid),
		TEST_CASE(test_get_fn),
		TEST_CASE(test_basic),
		TEST_CASE(test_tree_traversal),
		TEST_CASE(test_get_below),
		TEST_CASES_END()
	}
};

static struct unit_test_suite rib6_slow_tests = {
	.suite_name = "rib6 slow autotest",
	.setup = NULL,
	.teardown = NULL,
	.unit_test_cases = {
		TEST_CASE(test_multiple_create),
		TEST_CASES_END()
	}
};

/*
 * Do all unit tests.
 */
static int
test_rib6(void)
{
	return unit_test_suite_runner(&rib6_tests);
}

static int
test_slow_rib6(void)
{
	return unit_test_suite_runner(&rib6_slow_tests);
}

REGISTER_FAST_TEST(rib6_autotest, NOHUGE_OK, ASAN_OK, test_rib6);
REGISTER_PERF_TEST(rib6_slow_autotest, test_slow_rib6);
