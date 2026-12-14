# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2018 Vladimir Medvedkin <medvedkinv@gmail.com>
# Copyright(c) 2019 Intel Corporation

sources = files(
        'dir24_8.c',
        'fib_chunks.c',
        'pctrie.c',
        'pctrie_audit.c',
        'pctrie_lookup.c',
        'pctrie_pool.c',
        'pctrie_route.c',
        'pctrie_update.c',
        'rte_fib.c',
        'rte_fib6.c',
        'trie.c',
)
headers = files('rte_fib.h', 'rte_fib6.h', 'rte_fib_pctrie.h')
deps += ['rib']
deps += ['rcu']
deps += ['net']

if dpdk_conf.has('RTE_ARCH_X86_64')
    sources_avx512 += files('dir24_8_avx512.c', 'trie_avx512.c')
elif dpdk_conf.has('RTE_ARCH_RISCV')
    sources += files('dir24_8_rvv.c')
endif
