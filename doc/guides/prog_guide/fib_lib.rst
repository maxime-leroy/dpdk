..  SPDX-License-Identifier: BSD-3-Clause
    Copyright(c) 2021 Intel Corporation.

Forwarding Information Base (FIB) Library
=========================================

The FIB library provides a fast Longest Prefix Match (LPM) search for 32-bit
keys or 128-bit for IPv6. It can be used in a variety of applications,
the most typical of which is IPv4/IPv6 forwarding.

.. note::

   The API and implementation are very similar for IPv4 ``rte_fib`` API and IPv6 ``rte_fib6``
   API, therefore only the ``rte_fib`` API will be discussed here.
   Everything within this document except for the size of the prefixes is applicable to the
   ``rte_fib6`` API.


FIB API Overview
----------------

The main configuration struct contains:

* Type of :ref:`fib_dataplane_algorithms`.

* Default next hop ID.

* The maximum number of routes.

* Settings for the data algorithm (:ref:`will be discussed later <fib_dataplane_algorithms>`).

A FIB rule consists of a prefix and an associated next hop ID. The prefix consists
of an IPv4 network address (``uint32_t``) and the corresponding prefix length.
The prefix serves as the key and the next hop ID as the value while doing an LPM
search within FIB. The size of the next hop ID is variable and must be configured
during initialization.

The main methods within the ``rte_fib`` API are:

* ``rte_fib_add()``: Add a new route with a corresponding next hop ID to the
  table or update the next hop ID if the prefix already exists in a table.

* ``rte_fib_delete()``: Delete an existing route from the table.

* ``rte_fib_lookup_bulk()``: Provides a bulk Longest Prefix Match (LPM) lookup function
  for a set of IP addresses, it will return a set of corresponding next hop IDs.


Implementation details
----------------------

Internally FIB contains the ``rte_rib`` data struct to help maintain the dataplane struct.
The dataplane struct is opaque, so that users can add their own algorithm implementations.

.. _fib_dataplane_algorithms:


Dataplane Algorithms
--------------------


Dummy
~~~~~

This algorithm uses ``rte_rib`` as a dataplane struct. Lookups are relatively slow,
but extra memory isn't used for the dataplane struct. This algorithm should only
be used for testing and debugging purposes.

This algorithm will be used if the ``RTE_FIB_DUMMY`` type is configured as the
dataplane algorithm on FIB creation.


DIR-24-8
~~~~~~~~

The current implementation of this algorithm uses a variation of the DIR-24-8
algorithm that trades memory usage for improved LPM lookup speed.
This algorithm allows the lookup operation to be performed using only a single
memory read access in most cases. In the statistically rare case where the best
match rule has a depth larger than 24, the lookup operation will require two
memory read accesses.

This algorithm will be used if the ``RTE_FIB_DIR24_8`` type is configured as the
dataplane algorithm on FIB creation.

The main FIB configuration struct stores the dataplane parameters inside ``dir24_8``
within the ``rte_fib_conf`` and it consists of:

* ``nh_sz``: The size of the entry containing the next hop ID.
  This could be 1, 2, 4 or 8 bytes long.
  Note that all available bits except one are used to store the actual next hop ID.

* ``num_tbl8``: The number of tbl8 groups, each group consists of 256 entries
  corresponding to the ``nh_sz`` size.

The main elements of the dataplane struct for the DIR-24-8 algorithm are:

* TBL24: An array with 2\ :sup:`24` entries, corresponding to the ``nh_sz`` size.

* TBL8: An array of ``num_tbl8`` tbl8 groups.

The lookup algorithms logic can be seen in :numref:`fib_figure_dir_24_8_alg`:

.. _fib_figure_dir_24_8_alg:

.. figure:: img/dir_24_8_alg.*

   DIR-24-8 Lookup algorithm

The first table ``tbl24``, is indexed using the first 24 bits of the IP address to be looked up,
while the second table(s) ``tbl8``, is indexed using the last 8 bits of the IP address.
This means that depending on the outcome of trying to match the IP address of an incoming packet
to a rule stored in the tbl24 we might need to continue the lookup process in the second level.

Since every entry of the tbl24 can potentially point to a tbl8,
ideally we would have 2\ :sup:`24` tbl8s, which would be the same as having a
single table with 2\ :sup:`32` entries. This is not feasible due to resource restrictions.
Instead, this approach takes advantage of the fact that rules longer than 24 bits are very rare.
By splitting the process into two different tables/levels and limiting the number of tbl8s,
we can greatly reduce memory consumption while maintaining a very good lookup speed.
This method generally results in one memory access per lookup.

An entry in a tbl8 contains the following fields:

* The next hop ID.

* 1 bit indicating if the lookup should proceed inside the tbl8.


Path-compressed trie
~~~~~~~~~~~~~~~~~~~~

This algorithm is available for IPv4 and IPv6, with the same code for both.
It will be used if the ``RTE_FIB_PCTRIE`` or ``RTE_FIB6_PCTRIE`` type
is configured as the dataplane algorithm on FIB creation.

The address is read as a string of bytes in network order.
The first ``root_bits`` bits index a root array,
then the lookup goes through nodes of two kinds:

group
   An array of 256 entries indexed by the next byte of the address.

skip
   The address bytes that all the routes below have in common.
   A lookup compares them in one step and returns the inherited next hop
   when they differ.

Every entry is 64 bits long and holds either a next hop
(the 54-bit next hop ID and the length of the route it belongs to),
or a pointer to a group or a skip.
A next hop is written to every entry its route covers,
so a lookup never goes back up.
A route that has the next hop of its covering route is not written:
the lookups find that next hop above it.
The shape of the structure only depends on the routes written:
it does not depend on the order of the updates.
A host route below a covering route costs one skip
instead of a chain of 256-entry groups.

The configuration is given by ``pctrie.conf`` in ``rte_fib_conf``
or ``rte_fib6_conf``, a pointer to ``struct rte_fib_pctrie_conf``,
or NULL for the defaults:

``max_size``
   The most memory of the nodes in bytes, for a pool private to the FIB,
   or 0 for no limit. It must be 0 with a shared pool.

``flags``
   No flag is defined yet: it must be 0.

``root_bits``
   The number of address bits indexing the root array: 8, 16 or 24,
   or 0 for the default, 24 bits.
   The root array takes 8 bytes per entry.

``pool``
   A pool of type ``RTE_FIB_POOL_PCTRIE`` shared with other FIBs,
   or NULL for a private pool.

A pool takes memory by chunks when nodes are needed, up to its limit if any.
It gives back the chunks whose nodes are all free,
but one of each kind and those holding the nodes the deletes may need.
Nodes removed while lookups may still read them
keep their chunk until the readers have reported a quiescent state.
A pool of type ``RTE_FIB_POOL_PCTRIE`` created by ``rte_fib_pool_create()``
can be shared by any number of IPv4 and IPv6 FIBs.
It lives until it is released by ``rte_fib_pool_free()``
and its last FIB is freed.
``rte_fib_pool_get_stats()`` reports the memory of the nodes in use,
of the nodes waiting for the readers, of the nodes kept for all the routes,
and of the pool.
A pool has no lock: the application must serialize the calls
that create, change or free the FIBs sharing a pool,
and the calls on the pool itself.
A FIB that is freed gives its nodes back to the pool at once.

A pool owns the nodes that all the routes of its FIBs would take,
written or not, so that writing the routes that are not
when their covering route goes or changes its next hop never fails.
The ``reserved`` statistic of the pool is the memory of these nodes:
the pool does not give it back, even when few of them are in use.
An add that needs nodes the pool cannot provide leaves the FIB unchanged.
It fails with ``-ENOSPC`` when the pool is at its limit,
and with ``-ENOMEM`` when the memory of a chunk cannot be taken.
Deletes and next hop changes never fail.

With an RCU QSBR variable attached by ``rte_fib_rcu_qsbr_add()``
or ``rte_fib6_rcu_qsbr_add()``, the nodes removed by an update wait
in a deferred free list of the RCU library until the readers report
a quiescent state, and are never dropped.
When a node is needed and every free node of the pool still waits
for the readers, the update blocks until they report a quiescent state.
The ``dq_size``, ``reclaim_thd`` and ``reclaim_max`` fields are not used.
An update may wait for the readers, whatever the RCU mode:
the thread that updates a FIB must not be an online reader
of its RCU QSBR variable.

The FIBs sharing a pool take one RCU QSBR variable,
until the last of them is freed: attaching another one fails with ``-EINVAL``.

Without an RCU QSBR variable on its pool, a node removed by an update
is free again before the update returns, and may be reused or given back:
no lookup may run on the FIB while it is updated.

A burst may carry packets of several VRFs.
An application that keeps one FIB per VRF can gather its FIBs in a group
created by ``rte_fib_group_create()`` or ``rte_fib6_group_create()``.
A FIB joins a group when it is created, through the ``group``
or ``group6`` field of ``struct rte_fib_pctrie_conf``:
it must have the root size of the group and, for IPv4, its flags.
``rte_fib_group_lookup_bulk()`` and ``rte_fib6_group_lookup_bulk()``
then look up each address in its own FIB with one call,
given one dataplane pointer per address
(``rte_fib_get_dp()`` or ``rte_fib6_get_dp()``).
The root array sits at a fixed place of the dataplane structure,
so the root entry of an address is the first read,
as in a lookup in a single FIB.
The FIBs of a group stay independent: each one is created, sized and freed
on its own, and may use a pool of its own or a shared one.
The application must stop passing the dataplane pointer of a FIB
before freeing it, as for its other RCU protected structures.
A group is released by ``rte_fib_group_free()``
or ``rte_fib6_group_free()``, and lives until its last FIB is freed.


Use cases
---------

The FIB library is useful for any use cases that rely on the Longest Prefix Match (LPM)
algorithm such as IP forwarding or packet classification.

More complex use cases are also possible, as it is possible to have next hop IDs
which are 63 bits long (using ``RTE_FIB_DIR24_8_8B`` as a next hop size).
These use cases could include storing two next hop IDs inside the 63 bits of the next hop.
This may be useful to provide a fallback next hop ID, ASN or forwarding class
corresponding to a given prefix without having to perform an additional lookup.
