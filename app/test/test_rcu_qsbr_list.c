/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Maxime Leroy, Free SAS
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_errno.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_pause.h>
#include <rte_rcu_qsbr.h>
#include <rte_stdatomic.h>

#include "test.h"

#define READER_ID       0
#define MAX_OBJS        100000
#define MAGIC_LIVE      UINT64_C(0x11febeef)
#define MAGIC_FREED     UINT64_C(0xdeadbeef)

struct obj {
	RTE_ATOMIC(uint64_t) magic;     /* what a reader reads */
	uint32_t id;
	struct rte_rcu_qsbr_list_node link;
};

static struct rte_rcu_qsbr *qs;
static struct obj *objs;
static uint32_t freed_id[MAX_OBJS];
static unsigned int nb_freed;

static void
free_cb(void *arg, struct rte_rcu_qsbr_list_node *node)
{
	struct obj *o = container_of(node, struct obj, link);

	RTE_SET_USED(arg);
	freed_id[nb_freed++] = o->id;

	/* a callback is free to reuse the link */
	memset(node, 0xff, sizeof(*node));
}

static int
setup(void)
{
	size_t sz = rte_rcu_qsbr_get_memsize(1);
	unsigned int i;

	qs = rte_zmalloc(NULL, sz, RTE_CACHE_LINE_SIZE);
	objs = rte_zmalloc(NULL, MAX_OBJS * sizeof(*objs), RTE_CACHE_LINE_SIZE);
	if (qs == NULL || objs == NULL) {
		rte_free(qs);
		rte_free(objs);
		return -1;
	}

	for (i = 0; i < MAX_OBJS; i++)
		objs[i].id = i;
	return 0;
}

static void
teardown(void)
{
	rte_free(qs);
	rte_free(objs);
}

/* One reader, registered and online: it holds every grace period back. */
static int
reader_start(void)
{
	nb_freed = 0;
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_init(qs, 1), "QS init failed");
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_thread_register(qs, READER_ID),
			    "reader register failed");
	rte_rcu_qsbr_thread_online(qs, READER_ID);

	return TEST_SUCCESS;
}

static void
reader_stop(void)
{
	rte_rcu_qsbr_thread_offline(qs, READER_ID);
	rte_rcu_qsbr_thread_unregister(qs, READER_ID);
}

/* Wait for the readers from a thread that is not one of them. */
static uint64_t
list_synchronize(struct rte_rcu_qsbr_list *l)
{
	return rte_rcu_qsbr_list_synchronize(l, RTE_QSBR_THRID_INVALID);
}

/* Add the objects first..first+n-1. */
static void
add_objs(struct rte_rcu_qsbr_list *l, unsigned int first, unsigned int n)
{
	unsigned int i;

	for (i = first; i < first + n; i++)
		rte_rcu_qsbr_list_add(l, &objs[i].link);
}

/* The objects first..first+n-1 were freed in that order, from position pos. */
static int
check_freed(unsigned int pos, unsigned int first, unsigned int n)
{
	unsigned int i;

	TEST_ASSERT(pos + n <= nb_freed, "%u freed, expected at least %u",
		    nb_freed, pos + n);
	for (i = 0; i < n; i++) {
		TEST_ASSERT_EQUAL(freed_id[pos + i], first + i,
				  "object %u freed at position %u, expected %u",
				  freed_id[pos + i], pos + i, first + i);
	}

	return TEST_SUCCESS;
}

static int
test_invalid(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_init(NULL, qs, free_cb, NULL), 1,
			  "NULL list accepted");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	rte_errno = 0;
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_init(&l, qs, NULL, NULL), 1,
			  "NULL callback accepted");
	TEST_ASSERT_EQUAL(rte_errno, EINVAL, "rte_errno %d", rte_errno);
	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL),
			    "init failed");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "new list not empty");

	return TEST_SUCCESS;
}

static int
test_empty(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	rte_rcu_qsbr_list_seal(&l);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0, "reclaim on empty list");
	reader_stop();
	TEST_ASSERT_EQUAL(list_synchronize(&l), 0, "synchronize on empty list");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "count on empty list");
	TEST_ASSERT_EQUAL(nb_freed, 0, "callback called on empty list");

	return TEST_SUCCESS;
}

/*
 * Objects are freed only once sealed, and only once the reader has reported
 * a quiescent state after the seal.
 */
static int
test_grace_period(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	add_objs(&l, 0, 3);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 3, "count");

	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0, "open batch freed");

	rte_rcu_qsbr_list_seal(&l);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0,
			  "freed without a quiescent state after the seal");

	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 3, "not freed");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, 3), "order");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "count");

	/* the list is usable again once empty */
	add_objs(&l, 3, 1);
	rte_rcu_qsbr_list_seal(&l);
	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 1, "not freed");
	TEST_ASSERT_SUCCESS(check_freed(3, 3, 1), "order");
	reader_stop();

	return TEST_SUCCESS;
}

/* Without a QS variable, a batch is freed as soon as it is sealed. */
static int
test_no_reader(void)
{
	struct rte_rcu_qsbr_list l;

	nb_freed = 0;
	rte_rcu_qsbr_list_init(&l, NULL, free_cb, NULL);
	add_objs(&l, 0, 2);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0, "open batch freed");
	rte_rcu_qsbr_list_seal(&l);
	add_objs(&l, 2, 2);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 2, "sealed batch not freed");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, 2), "order");
	TEST_ASSERT_EQUAL(list_synchronize(&l), 2, "synchronize");
	TEST_ASSERT_SUCCESS(check_freed(2, 2, 2), "order");

	return TEST_SUCCESS;
}

/* Each batch waits for its own grace period, oldest first. */
static int
test_batches(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	add_objs(&l, 0, 2);
	rte_rcu_qsbr_list_seal(&l);
	rte_rcu_qsbr_quiescent(qs, READER_ID);
	add_objs(&l, 2, 3);
	rte_rcu_qsbr_list_seal(&l);
	add_objs(&l, 5, 1);

	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 2, "first batch only");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, 2), "order");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 4, "count");

	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 3, "second batch only");
	TEST_ASSERT_SUCCESS(check_freed(2, 2, 3), "order");

	reader_stop();
	TEST_ASSERT_EQUAL(list_synchronize(&l), 1, "open batch at synchronize");
	TEST_ASSERT_SUCCESS(check_freed(5, 5, 1), "order");

	return TEST_SUCCESS;
}

/*
 * More sealed batches than the list tracks: nothing is lost, nothing is
 * freed early. A batch merged into the newest one makes it wait for the new
 * grace period.
 */
static int
test_batch_overflow(void)
{
	const unsigned int n = RTE_RCU_QSBR_LIST_BATCHES;
	struct rte_rcu_qsbr_list l;
	unsigned int i;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	for (i = 0; i < n; i++) {
		add_objs(&l, 2 * i, 2);
		rte_rcu_qsbr_list_seal(&l);
	}

	/* covers the n batches sealed so far */
	rte_rcu_qsbr_quiescent(qs, READER_ID);

	/* three more batches, merged into the newest tracked one */
	for (i = n; i < n + 3; i++) {
		add_objs(&l, 2 * i, 2);
		rte_rcu_qsbr_list_seal(&l);
	}

	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 2 * (n + 3), "count");

	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 2 * (n - 1),
			  "the merged batch must wait for the new grace period");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, 2 * (n - 1)), "order");

	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 2 * 4, "merged batch");
	TEST_ASSERT_SUCCESS(check_freed(2 * (n - 1), 2 * (n - 1), 2 * 4), "order");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "count");
	reader_stop();

	return TEST_SUCCESS;
}

/* A stalled reader never makes an add fail or wait: the list has no limit. */
static int
test_stalled_reader(void)
{
	struct rte_rcu_qsbr_list l;
	unsigned int i;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	for (i = 0; i < MAX_OBJS; i += 10) {
		add_objs(&l, i, 10);
		rte_rcu_qsbr_list_seal(&l);
		TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0,
				  "freed under a stalled reader");
	}

	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), MAX_OBJS, "count");

	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), MAX_OBJS, "objects lost");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, MAX_OBJS), "order");
	reader_stop();

	return TEST_SUCCESS;
}

/* A synchronize frees the sealed batches and the open one. */
static int
test_synchronize(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	add_objs(&l, 0, 4);
	rte_rcu_qsbr_list_seal(&l);
	add_objs(&l, 4, 4);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0, "freed early");
	reader_stop();

	TEST_ASSERT_EQUAL(list_synchronize(&l), 8, "synchronize");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, 8), "order");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "count");
	TEST_ASSERT_EQUAL(list_synchronize(&l), 0, "second synchronize");

	return TEST_SUCCESS;
}

/* A caller that is itself an online reader gives its thread ID. */
static int
test_synchronize_reader(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	add_objs(&l, 0, 4);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_synchronize(&l, READER_ID), 4,
			  "synchronize from a reader");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "count");
	reader_stop();

	return TEST_SUCCESS;
}

/*
 * A drain frees everything at once, even with a reader that never reports a
 * quiescent state: the caller knows no reader can hold these objects.
 */
static int
test_drain(void)
{
	struct rte_rcu_qsbr_list l;

	TEST_ASSERT_SUCCESS(reader_start(), "reader");
	rte_rcu_qsbr_list_init(&l, qs, free_cb, NULL);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_drain(&l), 0, "drain of an empty list");
	add_objs(&l, 0, 3);
	rte_rcu_qsbr_list_seal(&l);
	add_objs(&l, 3, 2);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 0, "freed early");

	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_drain(&l), 5, "drain");
	TEST_ASSERT_SUCCESS(check_freed(0, 0, 5), "order");
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "count");

	/* the list is usable again */
	add_objs(&l, 5, 1);
	rte_rcu_qsbr_list_seal(&l);
	rte_rcu_qsbr_quiescent(qs, READER_ID);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_reclaim(&l), 1, "not freed");
	TEST_ASSERT_SUCCESS(check_freed(5, 5, 1), "order");
	reader_stop();

	return TEST_SUCCESS;
}

/*
 * A real reader: it follows a pointer to the current object and must never
 * see an object the writer has already freed.
 */
#define NB_SLOTS        64
#define STRESS_UPDATES  200000

static RTE_ATOMIC(struct obj *) current;
static RTE_ATOMIC(bool) stop;
static RTE_ATOMIC(uint64_t) bad_reads;
static struct obj *free_stack[NB_SLOTS];
static unsigned int nb_free_stack;

static void
stress_free_cb(void *arg, struct rte_rcu_qsbr_list_node *node)
{
	struct obj *o = container_of(node, struct obj, link);

	RTE_SET_USED(arg);
	rte_atomic_store_explicit(&o->magic, MAGIC_FREED, rte_memory_order_relaxed);
	free_stack[nb_free_stack++] = o;
}

static int
stress_reader(void *arg)
{
	struct obj *o;

	RTE_SET_USED(arg);
	rte_rcu_qsbr_thread_register(qs, READER_ID);
	rte_rcu_qsbr_thread_online(qs, READER_ID);
	while (!rte_atomic_load_explicit(&stop, rte_memory_order_relaxed)) {
		o = rte_atomic_load_explicit(&current, rte_memory_order_acquire);
		if (rte_atomic_load_explicit(&o->magic, rte_memory_order_relaxed) !=
		    MAGIC_LIVE)
			rte_atomic_fetch_add_explicit(&bad_reads, 1,
						      rte_memory_order_relaxed);
		rte_rcu_qsbr_quiescent(qs, READER_ID);
	}

	rte_rcu_qsbr_thread_offline(qs, READER_ID);
	rte_rcu_qsbr_thread_unregister(qs, READER_ID);

	return 0;
}

static int
test_stress(void)
{
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	struct rte_rcu_qsbr_list l;
	struct obj *o, *old;
	unsigned int i;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}

	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_init(qs, 1), "QS init failed");
	rte_rcu_qsbr_list_init(&l, qs, stress_free_cb, NULL);
	nb_free_stack = 0;
	for (i = 0; i < NB_SLOTS; i++)
		free_stack[nb_free_stack++] = &objs[i];
	rte_atomic_store_explicit(&stop, false, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&bad_reads, 0, rte_memory_order_relaxed);

	o = free_stack[--nb_free_stack];
	rte_atomic_store_explicit(&o->magic, MAGIC_LIVE, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&current, o, rte_memory_order_release);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(stress_reader, NULL, worker),
			    "reader launch failed");

	for (i = 0; i < STRESS_UPDATES; i++) {
		rte_rcu_qsbr_list_reclaim(&l);
		while (nb_free_stack == 0) {
			/* every object waits for the reader */
			rte_pause();
			rte_rcu_qsbr_list_reclaim(&l);
		}

		o = free_stack[--nb_free_stack];
		rte_atomic_store_explicit(&o->magic, MAGIC_LIVE,
					  rte_memory_order_relaxed);
		old = rte_atomic_exchange_explicit(&current, o,
						   rte_memory_order_acq_rel);
		rte_rcu_qsbr_list_add(&l, &old->link);
		rte_rcu_qsbr_list_seal(&l);
	}

	rte_atomic_store_explicit(&stop, true, rte_memory_order_relaxed);
	rte_eal_wait_lcore(worker);
	list_synchronize(&l);
	TEST_ASSERT_EQUAL(rte_rcu_qsbr_list_count(&l), 0, "objects left");
	TEST_ASSERT_EQUAL(nb_free_stack, NB_SLOTS - 1, "objects lost");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&bad_reads, rte_memory_order_relaxed), 0,
			  "reader saw a freed object");
	return TEST_SUCCESS;
}

/* A reader that holds an object for a while after the writer removed it. */
#define HOLD_US         10000

static RTE_ATOMIC(bool) held;

static int
holding_reader(void *arg)
{
	struct obj *o;

	RTE_SET_USED(arg);
	rte_rcu_qsbr_thread_register(qs, READER_ID);
	rte_rcu_qsbr_thread_online(qs, READER_ID);
	o = rte_atomic_load_explicit(&current, rte_memory_order_acquire);
	rte_atomic_store_explicit(&held, true, rte_memory_order_release);
	rte_delay_us_block(HOLD_US);
	if (rte_atomic_load_explicit(&o->magic, rte_memory_order_relaxed) != MAGIC_LIVE)
		rte_atomic_fetch_add_explicit(&bad_reads, 1, rte_memory_order_relaxed);

	rte_rcu_qsbr_thread_offline(qs, READER_ID);
	rte_rcu_qsbr_thread_unregister(qs, READER_ID);

	return 0;
}

/* A synchronize waits for a reader that still holds a removed object. */
static int
test_synchronize_waits(void)
{
	unsigned int worker = rte_get_next_lcore(-1, 1, 0);
	struct rte_rcu_qsbr_list l;
	uint64_t freed;

	if (worker == RTE_MAX_LCORE) {
		printf("Not enough lcores for the reader, skipping\n");
		return TEST_SKIPPED;
	}

	TEST_ASSERT_SUCCESS(rte_rcu_qsbr_init(qs, 1), "QS init failed");
	rte_rcu_qsbr_list_init(&l, qs, stress_free_cb, NULL);
	nb_free_stack = 0;
	rte_atomic_store_explicit(&held, false, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&bad_reads, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&objs[0].magic, MAGIC_LIVE, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&current, &objs[0], rte_memory_order_release);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(holding_reader, NULL, worker),
			    "reader launch failed");
	while (!rte_atomic_load_explicit(&held, rte_memory_order_acquire))
		rte_pause();

	rte_atomic_store_explicit(&current, NULL, rte_memory_order_release);
	rte_rcu_qsbr_list_add(&l, &objs[0].link);
	freed = list_synchronize(&l);
	rte_eal_wait_lcore(worker);
	TEST_ASSERT_EQUAL(freed, 1, "synchronize");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&bad_reads, rte_memory_order_relaxed), 0,
			  "object freed under its reader");

	return TEST_SUCCESS;
}

static struct unit_test_suite rcu_qsbr_list_tests = {
	.suite_name = "rcu qsbr deferred free list autotest",
	.setup = setup,
	.teardown = teardown,
	.unit_test_cases = {
		TEST_CASE(test_invalid),
		TEST_CASE(test_empty),
		TEST_CASE(test_grace_period),
		TEST_CASE(test_no_reader),
		TEST_CASE(test_batches),
		TEST_CASE(test_batch_overflow),
		TEST_CASE(test_stalled_reader),
		TEST_CASE(test_synchronize),
		TEST_CASE(test_synchronize_reader),
		TEST_CASE(test_drain),
		TEST_CASE(test_stress),
		TEST_CASE(test_synchronize_waits),
		TEST_CASES_END()
	}
};

static int
test_rcu_qsbr_list(void)
{
	return unit_test_suite_runner(&rcu_qsbr_list_tests);
}

REGISTER_FAST_TEST(rcu_qsbr_list_autotest, NOHUGE_OK, ASAN_OK, test_rcu_qsbr_list);
