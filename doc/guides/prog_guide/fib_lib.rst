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
   Two or more address bytes that all the routes below have in common;
   a single such byte is read by a group.
   A lookup compares them in one step; when they differ,
   it returns the next hop of the longest route ending before the first byte
   that differs.
   A route that ends between two of these bytes does not cut the skip:
   the skip becomes a wide skip, of 192 bytes instead of 64,
   which keeps that next hop for each of its bytes.

Every entry is 64 bits long and holds either a next hop
(the 54-bit next hop ID and the length of the route it belongs to),
or a pointer to a group or a skip.
A next hop is written to every entry its route covers,
so a lookup never goes back up.
A route that has the next hop of its covering route is not written:
the lookups find that next hop above it.
An update of the covering route takes longer
when it shows or hides many routes.
The flag ``RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION`` of the configuration
turns this compression by next hop off: every route is written.
The shape of the structure only depends on the routes written:
it does not depend on the order of the updates.
A /128 route alone below a root slot takes one skip of 64 bytes,
where one group per byte would take 27 kB with a root of 24 bits.

The configuration is given by ``pctrie`` in ``rte_fib_conf``
or ``rte_fib6_conf``, a ``struct rte_fib_pctrie_conf``
whose zeroes give the defaults:

``max_size``
   The limit, in kB, of the memory of the nodes, or 0 for none.
   Without a limit, the FIB takes what its routes need from the EAL heap.
   A limit keeps memory of that heap for its other users.

``flags``
   ``RTE_FIB_PCTRIE_F_NO_NH_COMPRESSION`` writes every route, or 0.

``root_bits``
   The number of address bits indexing the root array: 8, 16 or 24,
   or 0 for the default, 24 bits.
   The root array takes 8 bytes per entry.

The FIB takes memory by chunks of 16 groups, 256 skips or 16 wide skips,
about 33 KB, 16 KB and 3 KB, when nodes are needed,
up to its limit if any.
The limit counts the chunks of every kind, full or not:
an add can fail with ``-ENOSPC`` while another kind has free nodes.
It gives back the chunks whose nodes are all free,
but one of each kind and those holding the nodes the deletes may need,
with a margin of half the nodes of a chunk, so that routes that come and go
do not take and give back a chunk at each update.
An add that is refused a chunk first gives back that margin
and the chunks kept for later, of every kind, then asks again.
Nodes are never moved: a chunk keeps its memory while one of its nodes is in use.
Nodes removed while lookups may still read them
keep their chunk until an update finds that the readers
have reported a quiescent state:
until then, an add can fail with ``-ENOSPC`` at the limit.
The FIB owns the nodes that all its routes would take if none were hidden,
a skip for each of their groups,
and a group and a wide skip for each route that can end inside a skip,
so that showing a hidden route never fails
when its covering route goes or changes its next hop.
It does not give their memory back, even when few of them are in use.
An add leaves the FIB unchanged when the FIB cannot own
the nodes of the new route and keep free, on top of them,
the nodes of the largest add, 5 groups, 3 skips and 2 wide skips.
It fails with ``-ENOSPC`` when the FIB is at its limit,
and with ``-ENOMEM`` when the memory of a chunk cannot be taken.
Deletes and next hop changes never fail for lack of memory.

With an RCU QSBR variable attached by ``rte_fib_rcu_qsbr_add()``
or ``rte_fib6_rcu_qsbr_add()``, the nodes removed by an update wait
in a deferred free list of the RCU library until the readers report
a quiescent state, and are never dropped.
A later update takes them back.
When an update lacks free nodes and the FIB cannot take a chunk
(it is at its limit, or the memory cannot be taken),
the update blocks until the readers report a quiescent state
and the removed nodes are free again,
also in the ``RTE_FIB_QSBR_MODE_DQ`` mode.
The ``dq_size``, ``reclaim_thd`` and ``reclaim_max`` fields are not used.
An update may wait for the readers, whatever the RCU mode:
the thread that updates a FIB must not be an online reader
of its RCU QSBR variable.

Without an RCU QSBR variable, a node removed by an update
is free again before the update returns, and may be reused or given back:
no lookup may run on the FIB while it is updated.
A lookup would read freed memory.


Use cases
---------

The FIB library is useful for any use cases that rely on the Longest Prefix Match (LPM)
algorithm such as IP forwarding or packet classification.

More complex use cases are also possible, as it is possible to have next hop IDs
which are 63 bits long (using ``RTE_FIB_DIR24_8_8B`` as a next hop size).
These use cases could include storing two next hop IDs inside the 63 bits of the next hop.
This may be useful to provide a fallback next hop ID, ASN or forwarding class
corresponding to a given prefix without having to perform an additional lookup.
