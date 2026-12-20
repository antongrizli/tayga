/*
 *  addrmap.c -- address mapping routines
 *
 *  part of TAYGA <https://github.com/apalrd/tayga>
 *  Copyright (C) 2010  Nathan Lutchansky <lutchann@litech.org>
 *  Copyright (C) 2025  Andrew Palardy <andrew@apalrd.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 */

#include "tayga.h"
#include <stdatomic.h>

/**
 * @brief Check if an IPv4 address is valid
 *
 * Checks if an address is within the ranges which are reserved
 * by protocol, such as multicast, link-local, etc.
 *
 * @param a struct in_addr address to validate
 * @returns ERROR_DROP if invalid, else 0
 */
int validate_ip4_addr(const struct in_addr *a)
{
	uint32_t h = ntohl(a->s_addr);
	uint32_t oct = h >> 24;

	/* First octet == 0, first octet == 127, Class D (224.0.0.0/4),
	 * or Local Broadcast (255.255.255.255); Class E considered valid now. */
	if (oct == 0 || oct == 127 || (oct & 0xf0u) == 0xe0u || h == 0xffffffffu)
		return ERROR_DROP;

	/* Link-local block 169.254.0.0/16 */
	if ((h >> 16) == 0xa9feu)
		return ERROR_LOCAL;

	return ERROR_NONE;
}

/**
 * @brief Check if an IPv6 address is valid
 *
 * Checks if an address is within the ranges which are reserved
 * by protocol, such as multicast, link-local, etc.
 *
 * @param a struct in6_addr address to validate
 * @returns ERROR_DROP if invalid, else 0
 */
int validate_ip6_addr(const struct in6_addr *a)
{
	/* Well-known prefix for NAT64, plus Local-Use Space */
	if (a->s6_addr32[0] == WKPF)
		return ERROR_NONE;


	/* Reserved per RFC 2373 */
	if (!a->s6_addr[0])
		return ERROR_DROP;

	/* Multicast addresses */
	if (a->s6_addr[0] == 0xff)
		return ERROR_DROP;

	/* Link-local unicast addresses */
	if ((a->s6_addr16[0] & htons(0xffc0)) == htons(0xfe80))
		return ERROR_DROP;

	return ERROR_NONE;
}

/**
 * @brief Check if an IPv4 address is private
 *
 * Checks if an address is within the ranges which are reserved
 * by IANA, and therefore, must not be translated using the
 * well-known prefix (64:ff9b::/96)
 *
 * @param a struct in_addr address to validate
 * @returns ERROR_REJECT if invalid, else 0
 */
int is_private_ip4_addr(const struct in_addr *a)
{
	/* 10.0.0.0/8 RFC1918 */
	if ((a->s_addr & htonl(0xff000000)) == htonl(0x0a000000))
		return ERROR_REJECT;

	/* 100.64.0.0/10 RFC6598 */
	if ((a->s_addr & htonl(0xffc00000)) == htonl(0x64400000))
		return ERROR_REJECT;

	/* 172.16.0.0/12 RFC1918 */
	if ((a->s_addr & htonl(0xfff00000)) == htonl(0xac100000))
		return ERROR_REJECT;

	/* 192.0.2.0/24 RFC5737 */
	if ((a->s_addr & htonl(0xffffff00)) == htonl(0xc0000200))
		return ERROR_REJECT;

	/* 192.168.0.0/16 RFC1918 */
	if ((a->s_addr & htonl(0xffff0000)) == htonl(0xc0a80000))
		return ERROR_REJECT;

	/* 198.18.0.0/15 RFC2544 */
	if ((a->s_addr & htonl(0xfffe0000)) == htonl(0xc6120000))
		return ERROR_REJECT;

	/* 198.51.100.0/24 RFC5737 */
	if ((a->s_addr & htonl(0xffffff00)) == htonl(0xc6336400))
		return ERROR_REJECT;

	/* 203.0.113.0/24 RFC5737 */
	if ((a->s_addr & htonl(0xffffff00)) == htonl(0xcb007100))
		return ERROR_REJECT;

	/* 192.0.0.0/24 RFC6890 IETF Protocol Assignments (excluding 192.0.0.0/29 DS-Lite/CLAT per RFC 6877/6890) */
	if ((a->s_addr & htonl(0xffffff00)) == htonl(0xc0000000) &&
	    (a->s_addr & htonl(0xfffffff8)) != htonl(0xc0000000))
		return ERROR_REJECT;

	/* 192.88.99.0/24 RFC7526 Deprecated 6to4 Relay Anycast */
	if ((a->s_addr & htonl(0xffffff00)) == htonl(0xc0586300))
		return ERROR_REJECT;

	/* 240.0.0.0/4 RFC1112 Reserved (Class E) */
	if ((a->s_addr & htonl(0xf0000000)) == htonl(0xf0000000))
		return ERROR_REJECT;

	return ERROR_NONE;
}

static inline int is_wkpf_private_violation(const struct in6_addr *prefix,
					    const struct in_addr *addr4)
{
	return gcfg.wkpf_strict &&
	       prefix->s6_addr32[0] == WKPF &&
	       !prefix->s6_addr32[1] &&
	       !prefix->s6_addr32[2] &&
	       is_private_ip4_addr(addr4);
}

/**
 * @brief Calculate the mask of an IPv4 address
 *
 * @param mask Pointer to return mask
 * @param addr Pointer to address
 * @param len length in bits of IPv4 mask
 * @returns -1 if address has host bits of mask set
 */
int calc_ip4_mask(struct in_addr *mask, const struct in_addr *addr, int len)
{
	if (len < 0 || len > 32)
		return -1;
	mask->s_addr = htonl(len == 0 ? 0 : UINT32_MAX << (32 - len));
	return addr && (addr->s_addr & ~mask->s_addr) ? -1 : 0;
}

/**
 * @brief Calculate the mask of an IPv6 address
 *
 * @param mask Pointer to return mask
 * @param addr Pointer to address
 * @param len length in bits of IPv6 mask
 * @returns -1 if address has host bits of mask set
 */
int calc_ip6_mask(struct in6_addr *mask, const struct in6_addr *addr, int len)
{
	if (len < 0 || len > 128)
		return -1;
	memset(mask, 0, sizeof(*mask));
	for (int i = 0; i < 16; i++) {
		int bits = len - i * 8;
		if (bits >= 8)
			mask->s6_addr[i] = 0xff;
		else if (bits > 0)
			mask->s6_addr[i] = (uint8_t)(0xffu << (8 - bits));
	}
	if (addr)
		for (int i = 0; i < 16; i++)
			if (addr->s6_addr[i] & (uint8_t)~mask->s6_addr[i])
				return -1;
	return 0;
}

/* 64-bit finalizer (Murmur3 fmix64): every input bit affects every output
 * bit, so clients sharing a /64 prefix and differing only in low bits still
 * spread over all buckets.  The secret gcfg.rand seed keeps bucket placement
 * unpredictable to remote senders (hash-flooding). */
static inline uint64_t mix64(uint64_t k)
{
	k ^= k >> 33;
	k *= 0xff51afd7ed558ccdULL;
	k ^= k >> 33;
	k *= 0xc4ceb9fe1a85ec53ULL;
	k ^= k >> 33;
	return k;
}

#ifdef ADDRMAP_TEST_HOOK
#define HASH_LINKAGE
#else
#define HASH_LINKAGE static
#endif

HASH_LINKAGE uint32_t hash_ip4(const struct in_addr *addr4)
{
	if (!gcfg.hash_bits)
		return 0;
	uint64_t seed = ((uint64_t)gcfg.rand[0] << 32) | gcfg.rand[1];
	return (uint32_t)(mix64((uint64_t)addr4->s_addr ^ seed) >> (64 - gcfg.hash_bits));
}

HASH_LINKAGE uint32_t hash_ip6(const struct in6_addr *addr6)
{
	if (!gcfg.hash_bits)
		return 0;
	uint64_t w0, w1;
	memcpy(&w0, &addr6->s6_addr[0], sizeof(w0));
	memcpy(&w1, &addr6->s6_addr[8], sizeof(w1));
	uint64_t s0 = ((uint64_t)gcfg.rand[0] << 32) | gcfg.rand[1];
	uint64_t s1 = ((uint64_t)gcfg.rand[2] << 32) | gcfg.rand[3];
	uint64_t h = mix64(w0 ^ s0) ^ mix64(w1 ^ s1);
	return (uint32_t)(mix64(h) >> (64 - gcfg.hash_bits));
}

static void add_to_hash_table(struct cache_entry *c, uint32_t hash4,
		uint32_t hash6)
{
	assert(hash4 < (1u << gcfg.hash_bits) && hash6 < (1u << gcfg.hash_bits));
	/* create_cache() initialises every bucket before filling any. */
	assert(gcfg.hash_table4[hash4].next && gcfg.hash_table6[hash6].next);
	list_add(&c->hash4, &gcfg.hash_table4[hash4]);
	list_add(&c->hash6, &gcfg.hash_table6[hash6]);
}

/**
 * @brief Initialize address translation cache
 *
 * This function initializes the two hash sets used
 * for caching address translations.
 * If it has not been done already, this function allocates
 * `gcfg.cache_size` cache entries for the memory pool.
 *
 * The address translation state is a set of IPv4-IPv6 address pairs.
 * There is additional metada as well: see `struct cache_entry`.
 * These pairs are stored in the linked list `gcfg.list`.
 * The cache is two hash sets (`gcfg.hash_table4` and `gcfg.hash_table6`)
 * that let Tayga query elements of this set using the IPv4
 * or the IPv6 address.
 * These hash sets use separate-chaining with a fixed bucket size
 * (configurable as `gcfg.cache_size`),
 * so the code here must initialize each of the buckets.
 *
 */
int create_cache(void)
{
	addrmap_invalidate_front();
	int i, hash_size;
	struct list_head *entry;
	struct cache_entry *c;

	/* conffile.c enforces 4..24; hash_bits 0 (a single bucket) is also
	 * tolerated by the hash functions, so accept 0..24 here. */
	if (gcfg.hash_bits < 0 || gcfg.hash_bits > 24) {
		slog(LOG_CRIT, "Invalid hash table size\n");
		return ERROR_REJECT;
	}
	hash_size = 1 << gcfg.hash_bits;

	/* Zeroed so every bucket is defined even before the init loop below;
	 * hash4/hash6 indices are only known to be < hash_size at run time. */
	struct list_head *new4 = calloc(hash_size, sizeof(*new4));
	struct list_head *new6 = calloc(hash_size, sizeof(*new6));
	int new_pool = list_empty(&gcfg.cache_pool) && list_empty(&gcfg.cache_active);
	struct cache_entry *storage = new_pool ? calloc(gcfg.cache_size, sizeof(*storage)) : NULL;
	if (!new4 || !new6 || (new_pool && !storage)) {
		free(new4); free(new6); free(storage);
		errno = ENOMEM;
		slog(LOG_CRIT, "Unable to allocate mapping cache\n");
		return ERROR_REJECT;
	}
	free(gcfg.hash_table4); free(gcfg.hash_table6);
	gcfg.hash_table4 = new4; gcfg.hash_table6 = new6;
	for (i = 0; i < hash_size; ++i) {
		INIT_LIST_HEAD(&gcfg.hash_table4[i]);
		INIT_LIST_HEAD(&gcfg.hash_table6[i]);
	}

	if (new_pool) {
		c = storage;
		for (i = 0; i < gcfg.cache_size; ++i) {
			INIT_LIST_HEAD(&c->list);
			INIT_LIST_HEAD(&c->hash4);
			INIT_LIST_HEAD(&c->hash6);
			list_add_tail(&c->list, &gcfg.cache_pool);
			++c;
		}
	} else {
		list_for_each(entry, &gcfg.cache_active) {
			c = list_entry(entry, struct cache_entry, list);
			INIT_LIST_HEAD(&c->hash4);
			INIT_LIST_HEAD(&c->hash6);
			add_to_hash_table(c, hash_ip4(&c->addr4),
						hash_ip6(&c->addr6));
		}
	}
	return 0;
}


/* Per-thread front cache (PERF-001). Every worker used to take cache_mutex on
 * each packet, which collapsed throughput as threads were added. A thread now
 * remembers recent pairs privately and only revalidates against the shared
 * cache once per clock second (which also refreshes the shared last_use that
 * cache ageing and dynamic leases rely on). Anything that can change or remove
 * a mapping bumps g_map_gen, instantly invalidating all thread tables. */
atomic_uint g_map_gen = 1;
#define FC_BITS 8
struct fc_ent { struct in_addr a4; struct in6_addr a6; time_t ts; unsigned gen; uint32_t flags; };
static __thread struct fc_ent fc_tab4[1u << FC_BITS], fc_tab6[1u << FC_BITS];

void addrmap_invalidate_front(void)
{
	atomic_fetch_add_explicit(&g_map_gen, 1, memory_order_release);
}
static inline unsigned fc_idx4(const struct in_addr *a)
{
	return (a->s_addr * 0x9E3779B1u) >> (32 - FC_BITS);
}
static inline unsigned fc_idx6(const struct in6_addr *a)
{
	uint32_t h = a->s6_addr32[0] ^ (a->s6_addr32[1] * 0x85ebca6bu) ^ (a->s6_addr32[2] * 0xc2b2ae35u)
		^ (a->s6_addr32[3] * 0x9E3779B1u);
	return (h * 0x9E3779B1u) >> (32 - FC_BITS);
}

/* This must be called within cache mutex lock */
static struct cache_entry *cache_insert(const struct in_addr *addr4,
		const struct in6_addr *addr6,
		uint32_t hash4, uint32_t hash6)
{
	struct cache_entry *c;

	/* Both mapping and cache locks are held. Concurrent misses may already
	 * have inserted this pair while this caller waited for map_mutex. */
	struct list_head *entry;
	list_for_each(entry, &gcfg.hash_table4[hash4]) {
		c = list_entry(entry, struct cache_entry, hash4);
		if (c->addr4.s_addr == addr4->s_addr && IN6_ARE_ADDR_EQUAL(&c->addr6, addr6)) {
			c->last_use = now;
			return c;
		}
	}
	if (list_empty(&gcfg.cache_pool))
		return NULL;
	c = list_entry(gcfg.cache_pool.next, struct cache_entry, list);
	c->addr4 = *addr4;
	c->addr6 = *addr6;
	c->last_use = now;
	c->flags = 0;
	c->ip4_ident = 1;
	list_add(&c->list, &gcfg.cache_active);
	add_to_hash_table(c, hash4, hash6);
	return c;
}
/**
 * @brief Check if an IPv4 address is in the cache
 *
 * @param addr4 IPv4 address to check
 * @returns Cache entry, or NULL if none found
 */
/*
 * Flat prefix index for immutable configurations with many static maps
 * (SIIT-DC EAM tables).  The linked lists are scanned linearly, which costs
 * O(N) per cold lookup once the address cache is disabled.  The index keeps one
 * sorted array per distinct prefix length, longest first, and is only built
 * after configuration is final, so it needs no locking.
 */
#define PFX_INDEX_MIN_ENTRIES 9

struct idx4_ent { uint32_t addr; struct map4 *m; };
struct idx4_len { uint32_t mask; size_t n; struct idx4_ent *e; };
struct idx6_ent { uint64_t hi, lo; struct map6 *m; };
struct idx6_len { uint64_t mhi, mlo; size_t n; struct idx6_ent *e; };

static struct idx4_len *g_idx4;
static size_t g_idx4_n;
static struct idx6_len *g_idx6;
static size_t g_idx6_n;

static int idx4_cmp(const void *a, const void *b)
{
	uint32_t x = ((const struct idx4_ent *)a)->addr, y = ((const struct idx4_ent *)b)->addr;
	return x < y ? -1 : x > y;
}

static int idx6_cmp(const void *a, const void *b)
{
	const struct idx6_ent *x = a, *y = b;
	if (x->hi != y->hi) return x->hi < y->hi ? -1 : 1;
	return x->lo < y->lo ? -1 : x->lo > y->lo;
}

static uint64_t load_be64(const uint8_t *p)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
	return v;
}

void addrmap_free_index(void)
{
	for (size_t i = 0; i < g_idx4_n; i++) free(g_idx4[i].e);
	for (size_t i = 0; i < g_idx6_n; i++) free(g_idx6[i].e);
	free(g_idx4); free(g_idx6);
	g_idx4 = NULL; g_idx6 = NULL; g_idx4_n = g_idx6_n = 0;
}

/* Build the index from the (final, immutable) lists; 0 = built or not needed. */
int addrmap_build_index(void)
{
	size_t n4 = 0, n6 = 0;
	struct list_head *entry;

	addrmap_free_index();
	list_for_each(entry, &gcfg.map4_list) n4++;
	list_for_each(entry, &gcfg.map6_list) n6++;
	if (n4 < PFX_INDEX_MIN_ENTRIES && n6 < PFX_INDEX_MIN_ENTRIES)
		return 0;

	/* IPv4: one group per prefix length, 32 down to 0 */
	struct idx4_len *g4 = calloc(33, sizeof(*g4));
	struct idx6_len *g6 = calloc(129, sizeof(*g6));
	if (!g4 || !g6) goto oom;
	list_for_each(entry, &gcfg.map4_list) {
		struct map4 *m = list_entry(entry, struct map4, list);
		g4[m->prefix_len].n++;
	}
	list_for_each(entry, &gcfg.map6_list) {
		struct map6 *m = list_entry(entry, struct map6, list);
		g6[m->prefix_len].n++;
	}
	for (int l = 0; l <= 32; l++) {
		if (!g4[l].n) continue;
		g4[l].e = malloc(g4[l].n * sizeof(*g4[l].e));
		if (!g4[l].e) goto oom;
		g4[l].mask = l ? 0xffffffffu << (32 - l) : 0;
		g4[l].n = 0;
	}
	for (int l = 0; l <= 128; l++) {
		if (!g6[l].n) continue;
		g6[l].e = malloc(g6[l].n * sizeof(*g6[l].e));
		if (!g6[l].e) goto oom;
		g6[l].mhi = l >= 64 ? ~0ull : (l ? ~0ull << (64 - l) : 0);
		g6[l].mlo = l <= 64 ? 0 : (l >= 128 ? ~0ull : ~0ull << (128 - l));
		g6[l].n = 0;
	}
	list_for_each(entry, &gcfg.map4_list) {
		struct map4 *m = list_entry(entry, struct map4, list);
		struct idx4_len *g = &g4[m->prefix_len];
		g->e[g->n].addr = ntohl(m->addr.s_addr) & g->mask;
		g->e[g->n++].m = m;
	}
	list_for_each(entry, &gcfg.map6_list) {
		struct map6 *m = list_entry(entry, struct map6, list);
		struct idx6_len *g = &g6[m->prefix_len];
		g->e[g->n].hi = load_be64(m->addr.s6_addr) & g->mhi;
		g->e[g->n].lo = load_be64(m->addr.s6_addr + 8) & g->mlo;
		g->e[g->n++].m = m;
	}
	for (int l = 0; l <= 32; l++) if (g4[l].n) qsort(g4[l].e, g4[l].n, sizeof(*g4[l].e), idx4_cmp);
	for (int l = 0; l <= 128; l++) if (g6[l].n) qsort(g6[l].e, g6[l].n, sizeof(*g6[l].e), idx6_cmp);
	/* Compact into longest-first arrays of non-empty groups. */
	struct idx4_len *c4 = calloc(33, sizeof(*c4));
	struct idx6_len *c6 = calloc(129, sizeof(*c6));
	if (!c4 || !c6) { free(c4); free(c6); goto oom; }
	for (int l = 32; l >= 0; l--) if (g4[l].n) c4[g_idx4_n++] = g4[l];
	for (int l = 128; l >= 0; l--) if (g6[l].n) c6[g_idx6_n++] = g6[l];
	free(g4); free(g6);
	g_idx4 = c4; g_idx6 = c6;
	return 0;
oom:
	if (g4) for (int l = 0; l <= 32; l++) free(g4[l].e);
	if (g6) for (int l = 0; l <= 128; l++) free(g6[l].e);
	free(g4); free(g6);
	g_idx4_n = g_idx6_n = 0;
	slog(LOG_WARNING, "Unable to allocate prefix index; using linear map lookup\n");
	return 0;
}

static struct map4 *find_map4_linear(const struct in_addr *addr4)
{
	struct list_head *entry;
	struct map4 *m;

	list_for_each(entry, &gcfg.map4_list) {
		m = list_entry(entry, struct map4, list);
		if (m->addr.s_addr == (m->mask.s_addr & addr4->s_addr))
			return m;
	}
	return NULL;
}

struct map4 *find_map4(const struct in_addr *addr4)
{
	if (g_idx4) {
		uint32_t a = ntohl(addr4->s_addr);
		for (size_t i = 0; i < g_idx4_n; i++) {
			const struct idx4_len *g = &g_idx4[i];
			struct idx4_ent key = { a & g->mask, NULL };
			const struct idx4_ent *hit = bsearch(&key, g->e, g->n, sizeof(*g->e), idx4_cmp);
			if (hit) return hit->m;
		}
		return NULL;
	}
	return find_map4_linear(addr4);
}
/**
 * @brief Check if an IPv6 address is in the cache
 *
 * @param addr6 IPv6 address to check
 * @returns Cache entry, or NULL if none found
 */
struct map6 *find_map6(const struct in6_addr *addr6)
{
	struct list_head *entry;
	struct map6 *m;

	if (g_idx6) {
		uint64_t hi = load_be64(addr6->s6_addr), lo = load_be64(addr6->s6_addr + 8);
		for (size_t i = 0; i < g_idx6_n; i++) {
			const struct idx6_len *g = &g_idx6[i];
			struct idx6_ent key = { hi & g->mhi, lo & g->mlo, NULL };
			const struct idx6_ent *hit = bsearch(&key, g->e, g->n, sizeof(*g->e), idx6_cmp);
			if (hit) return hit->m;
		}
		return NULL;
	}
	list_for_each(entry, &gcfg.map6_list) {
		m = list_entry(entry, struct map6, list);
		if (IN6_IS_IN_NET(addr6, &m->addr, &m->mask))
			return m;
	}
	return NULL;
}
/**
 * @brief Insert an IPv4 entry into the map
 *
 * @param map4 Entry to add
 * @param[out] conflict Pointer to return conflicting object
 * @returns -1 on conflict
 * Caller must possess map mutex
 */
int insert_map4_to(struct list_head *head, struct map4 *m, struct map4 **conflict)
{
	struct list_head *entry;
	struct list_head *insert_pos = NULL;
	struct map4 *s;

	list_for_each(entry, head) {
		s = list_entry(entry, struct map4, list);
		if (s->prefix_len == m->prefix_len &&
				s->addr.s_addr == m->addr.s_addr)
			goto conflict;
		if (s->prefix_len < m->prefix_len && !insert_pos)
			insert_pos = entry;
	}
	list_add_tail(&m->list, insert_pos ? insert_pos : head);
	return 0;

conflict:
	if (conflict)
		*conflict = s;
	return -1;
}

int insert_map4(struct map4 *m, struct map4 **conflict)
{
	return insert_map4_to(&gcfg.map4_list, m, conflict);
}
/**
 * @brief Insert an IPv6 entry into the map
 *
 * @param map6 Entry to add
 * @param[out] conflict Pointer to return conflicting object
 * @returns -1 on conflict
 * Caller must possess map mutex
 */
int insert_map6_to(struct list_head *head, struct map6 *m, struct map6 **conflict)
{
	struct list_head *entry, *insert_pos = NULL;
	struct map6 *s;

	list_for_each(entry, head) {
		s = list_entry(entry, struct map6, list);
		if (s->prefix_len == m->prefix_len &&
				IN6_ARE_ADDR_EQUAL(&s->addr, &m->addr))
			goto conflict;
		/* RFC 7757: overlapping static EAM entries of different prefix
		 * lengths are allowed and resolved by longest-prefix match. */
		if (s->prefix_len < m->prefix_len) {
			if ((s->type != MAP_TYPE_STATIC || m->type != MAP_TYPE_STATIC) &&
					IN6_IS_IN_NET(&m->addr, &s->addr, &s->mask))
				goto conflict;
			if (!insert_pos)
				insert_pos = entry;
		} else if ((s->type != MAP_TYPE_STATIC || m->type != MAP_TYPE_STATIC) &&
				IN6_IS_IN_NET(&s->addr, &m->addr, &m->mask)) {
			goto conflict;
		}
	}
	list_add_tail(&m->list, insert_pos ? insert_pos : head);
	return 0;

conflict:
	if (conflict)
		*conflict = s;
	return -1;
}

int insert_map6(struct map6 *m, struct map6 **conflict)
{
	return insert_map6_to(&gcfg.map6_list, m, conflict);
}
/**
 * @brief Append an IPv4 address to an IPv6 translation prefix
 *
 * @param[out] addr6 Return IPv6 address
 * @param[in] addr4 IPv4 address
 * @param[in] prefix IPv6 Prefix
 * @param[in] prefix_len IPv6 prefix length (must be defined by RFC6052)
 * @returns ERROR_DROP on invalid prefix
 */
int append_to_prefix(struct in6_addr *addr6, const struct in_addr *addr4,
		const struct in6_addr *prefix, int prefix_len)
{
	/* Do not allow invalid addresses to be appended to prefix */
	if(validate_ip4_addr(addr4)) return ERROR_DROP;

	/* Do not allow translation of well-known prefix with private IPv4
	 * But still allow local-use prefix */
	if (is_wkpf_private_violation(prefix, addr4))
		return ERROR_REJECT;

	switch (prefix_len) {
	case 32:
		addr6->s6_addr32[0] = prefix->s6_addr32[0];
		addr6->s6_addr32[1] = addr4->s_addr;
		addr6->s6_addr32[2] = 0;
		addr6->s6_addr32[3] = 0;
		return ERROR_NONE;
	case 40:
		addr6->s6_addr32[0] = prefix->s6_addr32[0];
        addr6->s6_addr32[1] = BIG_LITTLE(
                prefix->s6_addr32[1] | (addr4->s_addr >> 8),
                prefix->s6_addr32[1] | (addr4->s_addr << 8));
        addr6->s6_addr32[2] = BIG_LITTLE(
                (addr4->s_addr << 16) & 0x00ff0000,
                (addr4->s_addr >> 16) & 0x0000ff00);
		addr6->s6_addr32[3] = 0;
		return ERROR_NONE;
	case 48:
		addr6->s6_addr32[0] = prefix->s6_addr32[0];
		addr6->s6_addr32[1] = BIG_LITTLE(
                prefix->s6_addr32[1] | (addr4->s_addr >> 16),
                prefix->s6_addr32[1] | (addr4->s_addr << 16));
		addr6->s6_addr32[2] = BIG_LITTLE(
                (addr4->s_addr << 8) & 0x00ffff00,
                (addr4->s_addr >> 8) & 0x00ffff00);
		addr6->s6_addr32[3] = 0;
		return ERROR_NONE;
	case 56:
		addr6->s6_addr32[0] = prefix->s6_addr32[0];
		addr6->s6_addr32[1] = BIG_LITTLE(
                prefix->s6_addr32[1] | (addr4->s_addr >> 24),
                prefix->s6_addr32[1] | (addr4->s_addr << 24));
		addr6->s6_addr32[2] = BIG_LITTLE(
                addr4->s_addr & 0x00ffffff,
                addr4->s_addr & 0xffffff00);
		addr6->s6_addr32[3] = 0;
		return ERROR_NONE;
	case 64:
		addr6->s6_addr32[0] = prefix->s6_addr32[0];
		addr6->s6_addr32[1] = prefix->s6_addr32[1];
		addr6->s6_addr32[2] = BIG_LITTLE(
                addr4->s_addr >> 8,
                addr4->s_addr << 8);
		addr6->s6_addr32[3] = BIG_LITTLE(
                addr4->s_addr << 24,
                addr4->s_addr >> 24);
		return ERROR_NONE;
	case 96:
		addr6->s6_addr32[0] = prefix->s6_addr32[0];
		addr6->s6_addr32[1] = prefix->s6_addr32[1];
		addr6->s6_addr32[2] = prefix->s6_addr32[2];
		addr6->s6_addr32[3] = addr4->s_addr;
		return ERROR_NONE;
	default:
		return ERROR_DROP;
	}
}

/**
 * @brief Map IPv4 to IPv6
 *
 * @param[out] addr6 Return IPv6 address
 * @param[in] addr4 IPv4 address
 * @param[out] c_ptr Cache entry
 * @returns ERROR_REJECT or ERROR_DROP on error
 */
int map_ip4_to_ip6(struct in6_addr *addr6, const struct in_addr *addr4)
{
	uint32_t hash = 0;
	int ret;
	int cache_pair = 1;
	int is_rfc6052 = 0;
	struct list_head *entry;
	struct cache_entry *c;
	struct map4 *map4;
	struct map_static *s;
	struct map_dynamic *d = NULL;

	unsigned gen = 0;
	time_t t_now = 0;
	struct fc_ent *fe = NULL;
	if (gcfg.cache_size) {
		gen = atomic_load_explicit(&g_map_gen, memory_order_acquire);
		t_now = atomic_load_explicit(&now, memory_order_relaxed);
		fe = &fc_tab4[fc_idx4(addr4)];
		if (fe->gen == gen && fe->ts == t_now && fe->a4.s_addr == addr4->s_addr) {
			*addr6 = fe->a6;
			return 0;
		}
		hash = hash_ip4(addr4);

		pthread_mutex_lock(&gcfg.cache_mutex);
		list_for_each(entry, &gcfg.hash_table4[hash]) {
			c = list_entry(entry, struct cache_entry, hash4);
			if (addr4->s_addr == c->addr4.s_addr) {
				*addr6 = c->addr6;
				if (c->last_use != now)	/* avoid dirtying the line on every hit */
					c->last_use = now;
				uint32_t cflags = c->flags;
				pthread_mutex_unlock(&gcfg.cache_mutex);
				fe->a4 = *addr4; fe->a6 = *addr6; fe->ts = t_now; fe->gen = gen; fe->flags = cflags;
				return 0;
			}
		}
		pthread_mutex_unlock(&gcfg.cache_mutex);
	}


	if (!gcfg.maps_immutable)
		pthread_mutex_lock(&gcfg.map_mutex);
	map4 = find_map4(addr4);

	if (!map4) {
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_REJECT;
	}

	switch (map4->type) {
	case MAP_TYPE_STATIC:
		s = container_of(map4, struct map_static, map4);
		*addr6 = s->map6.addr;
		uint32_t suffix = ntohl(addr4->s_addr) & ~ntohl(map4->mask.s_addr);
		int bits = 32 - map4->prefix_len;
		cache_pair = s->map6.prefix_len + bits == 128;
		if (s->map6.prefix_len + bits == 128) {
			/* Preserve the common equal-width mapping fast path. */
			addr6->s6_addr32[3] |= htonl(suffix);
		} else if (bits > 0) {
			int pos = s->map6.prefix_len;
			int word = pos / 32;
			int off = pos % 32;
			uint64_t shifted = (uint64_t)suffix << (64 - off - bits);
			addr6->s6_addr32[word] |= htonl((uint32_t)(shifted >> 32));
			if (off + bits > 32)
				addr6->s6_addr32[word + 1] |= htonl((uint32_t)shifted);
		}
		/* Host outputs were validated at admission. insert_map6 rejects
		 * overlapping IPv6 ranges, including /32-to-shorter-v6 EAMs;
		 * config/reload also exclude self mappings. Keep those invariants. */
		if (unlikely(bits > 0)) {
			if (validate_ip6_addr(addr6) < 0 || IN6_ARE_ADDR_EQUAL(&gcfg.local_addr6, addr6)) {
				if (!gcfg.maps_immutable)
					pthread_mutex_unlock(&gcfg.map_mutex);
				return ERROR_DROP;
			}
			if (find_map6(addr6) != &s->map6) {
				if (gcfg.debug_log && (gcfg.log_opts & LOG_OPT_DROP))
					slog(LOG_DEBUG, "%s:%d Dropping packet due to hairpin condition\n", __FUNCTION__, __LINE__);
				if (!gcfg.maps_immutable)
					pthread_mutex_unlock(&gcfg.map_mutex);
				return ERROR_DROP;
			}
		}
		break;
	case MAP_TYPE_RFC6052:
		is_rfc6052 = 1;
		s = container_of(map4, struct map_static, map4);
		ret = append_to_prefix(addr6, addr4, &s->map6.addr,s->map6.prefix_len);
		if (ret < 0) {
			if (!gcfg.maps_immutable)
				pthread_mutex_unlock(&gcfg.map_mutex);
			return ret;
		}
		break;
	case MAP_TYPE_DYNAMIC_POOL:
		if (gcfg.debug_log && (gcfg.log_opts & LOG_OPT_REJECT))
			slog(LOG_DEBUG,"%s:%d Address map is dynamic pool\n",__FUNCTION__,__LINE__);
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_REJECT;
	case MAP_TYPE_DYNAMIC_HOST:
		d = container_of(map4, struct map_dynamic, map4);
		*addr6 = d->map6.addr;
		d->last_use = now;
		break;
	default:
		if (gcfg.debug_log && (gcfg.log_opts & LOG_OPT_DROP))
			slog(LOG_DEBUG,"%s:%d Hit default case\n",__FUNCTION__,__LINE__);
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_DROP;
	}
	if (gcfg.cache_size && cache_pair) {
		pthread_mutex_lock(&gcfg.cache_mutex);
#ifdef ADDRMAP_TEST_HOOK
		extern void addrmap_test_before_publish(void);
		addrmap_test_before_publish();
#endif
		c = cache_insert(addr4, addr6, hash, hash_ip6(addr6));

		uint32_t cflags = 0;
		if (c) {
			if (is_rfc6052)
				c->flags |= CACHE_F_RFC6052;
			if (d) {
				d->cache_entry = c;
				c->flags |= CACHE_F_REP_AGEOUT;
			}
			cflags = c->flags;
		}
		pthread_mutex_unlock(&gcfg.cache_mutex);
		if (c && fe) { fe->a4 = *addr4; fe->a6 = *addr6; fe->ts = t_now; fe->gen = gen; fe->flags = cflags; }
	}

	if (!gcfg.maps_immutable)
		pthread_mutex_unlock(&gcfg.map_mutex);
	return ERROR_NONE;
}

static int extract_from_prefix(struct in_addr *addr4,
		const struct in6_addr *addr6, int prefix_len)
{
	/* RFC 6052 §2.2: bits 64..71 (u-octet) and trailing suffix bits
	 * beyond the embedded IPv4 address are ignored on extraction. */
	const uint8_t *a = addr6->s6_addr;
	uint8_t b[4];

	switch (prefix_len) {
	case 32:
		addr4->s_addr = addr6->s6_addr32[1];
		break;
	case 40:
		b[0] = a[5]; b[1] = a[6]; b[2] = a[7]; b[3] = a[9];
		memcpy(&addr4->s_addr, b, 4);
		break;
	case 48:
		b[0] = a[6]; b[1] = a[7]; b[2] = a[9]; b[3] = a[10];
		memcpy(&addr4->s_addr, b, 4);
		break;
	case 56:
		b[0] = a[7]; b[1] = a[9]; b[2] = a[10]; b[3] = a[11];
		memcpy(&addr4->s_addr, b, 4);
		break;
	case 64:
		b[0] = a[9]; b[1] = a[10]; b[2] = a[11]; b[3] = a[12];
		memcpy(&addr4->s_addr, b, 4);
		break;
	case 96:
		addr4->s_addr = addr6->s6_addr32[3];
		break;
	default:
		return ERROR_DROP;
	}
	/* This function may return ERROR_LOCAL or ERROR_DROP */
	return validate_ip4_addr(addr4);
}
/**
 * @brief Map IPv6 to IPv4
 *
 * @param[out] addr4 Return IPv6 address
 * @param[in] addr6 IPv4 address
 * @param[in] dyn_allow Allow dynamic allocation for this mapping
 * @returns ERROR_REJECT or ERROR_DROP on error
 */
int map_ip6_to_ip4(struct in_addr *addr4, const struct in6_addr *addr6, int dyn_alloc)
{
	uint32_t hash = 0;
	int ret = 0;
	int cache_pair = 1;
	int is_rfc6052 = 0;
	struct list_head *entry;
	struct cache_entry *c;
	struct map6 *map6;
	struct map_static *s;
	struct map_dynamic *d = NULL;

	unsigned gen = 0;
	time_t t_now = 0;
	struct fc_ent *fe = NULL;
	if (gcfg.cache_size) {
		gen = atomic_load_explicit(&g_map_gen, memory_order_acquire);
		t_now = atomic_load_explicit(&now, memory_order_relaxed);
		fe = &fc_tab6[fc_idx6(addr6)];
		if (fe->gen == gen && fe->ts == t_now && IN6_ARE_ADDR_EQUAL(&fe->a6, addr6)) {
			if (dyn_alloc && gcfg.dynamic_pool && (fe->flags & CACHE_F_RFC6052))
				return ERROR_DROP;
			*addr4 = fe->a4;
			return 0;
		}
		hash = hash_ip6(addr6);

		pthread_mutex_lock(&gcfg.cache_mutex);
		list_for_each(entry, &gcfg.hash_table6[hash]) {
			c = list_entry(entry, struct cache_entry, hash6);
			if (IN6_ARE_ADDR_EQUAL(addr6, &c->addr6)) {
				if (dyn_alloc && gcfg.dynamic_pool && (c->flags & CACHE_F_RFC6052)) {
					pthread_mutex_unlock(&gcfg.cache_mutex);
					return ERROR_DROP;
				}
				*addr4 = c->addr4;
				if (c->last_use != now)	/* avoid dirtying the line on every hit */
					c->last_use = now;
				uint32_t cflags = c->flags;
				pthread_mutex_unlock(&gcfg.cache_mutex);
				fe->a4 = *addr4; fe->a6 = *addr6; fe->ts = t_now; fe->gen = gen; fe->flags = cflags;
				return 0;
			}
		}
		pthread_mutex_unlock(&gcfg.cache_mutex);
	}
	if (!gcfg.maps_immutable)
		pthread_mutex_lock(&gcfg.map_mutex);
	map6 = find_map6(addr6);

	if (!map6) {
		if (dyn_alloc)
			map6 = assign_dynamic(addr6);
		if (!map6) {
			if (!gcfg.maps_immutable)
				pthread_mutex_unlock(&gcfg.map_mutex);
			return ERROR_REJECT; //TODO what's the right behavior here
		}
	}

	switch (map6->type) {
	case MAP_TYPE_STATIC:
		s = container_of(map6, struct map_static, map6);

		uint32_t suffix = 0;
		int bits = 32 - s->map4.prefix_len;
		cache_pair = map6->prefix_len + bits == 128;
		if (map6->prefix_len + bits == 128) {
			suffix = ntohl(addr6->s6_addr32[3]) & ~ntohl(s->map4.mask.s_addr);
		} else if (bits > 0) {
			int pos = map6->prefix_len;
			int word = pos / 32;
			int off = pos % 32;
			uint64_t raw = ((uint64_t)ntohl(addr6->s6_addr32[word]) << 32) |
			               (off + bits > 32 ? (uint64_t)ntohl(addr6->s6_addr32[word + 1]) : 0ULL);
			suffix = (uint32_t)((raw >> (64 - off - bits)) & (UINT64_MAX >> (64 - bits)));
		}
		addr4->s_addr = s->map4.addr.s_addr | htonl(suffix);
		/* Host outputs were validated at admission. insert_map6 rejects
		 * overlapping IPv6 ranges, including /32-to-shorter-v6 EAMs;
		 * config/reload also exclude self mappings. Keep those invariants. */
		if (unlikely(bits > 0)) {
			if (validate_ip4_addr(addr4) < 0 || gcfg.local_addr4.s_addr == addr4->s_addr) {
				if (!gcfg.maps_immutable)
					pthread_mutex_unlock(&gcfg.map_mutex);
				return ERROR_DROP;
			}
			if (find_map4(addr4) != &s->map4) {
				if (gcfg.debug_log && (gcfg.log_opts & LOG_OPT_DROP))
					slog(LOG_DEBUG, "%s:%d Dropping packet due to hairpin condition\n", __FUNCTION__, __LINE__);
				if (!gcfg.maps_immutable)
					pthread_mutex_unlock(&gcfg.map_mutex);
				return ERROR_DROP;
			}
		}
		break;
	case MAP_TYPE_RFC6052:
		if (dyn_alloc && gcfg.dynamic_pool) {
			if (!gcfg.maps_immutable)
				pthread_mutex_unlock(&gcfg.map_mutex);
			return ERROR_DROP;
		}
		is_rfc6052 = 1;
		ret = extract_from_prefix(addr4, addr6, map6->prefix_len);
		if (ret < 0) {
			if (!gcfg.maps_immutable)
				pthread_mutex_unlock(&gcfg.map_mutex);
			return ERROR_DROP;
		}
		if (is_wkpf_private_violation(&map6->addr, addr4)) {
			if (!gcfg.maps_immutable)
				pthread_mutex_unlock(&gcfg.map_mutex);
			return ERROR_REJECT;
		}
		s = container_of(map6, struct map_static, map6);
		if (find_map4(addr4) != &s->map4){
			if (gcfg.debug_log && (gcfg.log_opts & LOG_OPT_DROP))
				slog(LOG_DEBUG,"%s:%d Dropping packet due to hairpin condition\n",__FUNCTION__,__LINE__);
			if (!gcfg.maps_immutable)
				pthread_mutex_unlock(&gcfg.map_mutex);
			return ERROR_DROP;
		}
		if (gcfg.cache_size && map6->prefix_len != 96) {
			struct in6_addr canon;
			cache_pair = append_to_prefix(&canon, addr4, &s->map6.addr, map6->prefix_len) == 0 &&
				IN6_ARE_ADDR_EQUAL(addr6, &canon);
		}
		break;
	case MAP_TYPE_DYNAMIC_HOST:
		d = container_of(map6, struct map_dynamic, map6);
		*addr4 = d->map4.addr;
		d->last_use = now;
		break;
	default:
		if (gcfg.debug_log && (gcfg.log_opts & LOG_OPT_DROP))
			slog(LOG_DEBUG,"%s:%d Dropping packet due to default case\n",__FUNCTION__,__LINE__);
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_DROP;
	}
	if (gcfg.cache_size && cache_pair) {
		pthread_mutex_lock(&gcfg.cache_mutex);
#ifdef ADDRMAP_TEST_HOOK
		extern void addrmap_test_before_publish(void);
		addrmap_test_before_publish();
#endif
		c = cache_insert(addr4, addr6, hash_ip4(addr4), hash);

		uint32_t cflags = 0;
		if (c) {
			if (is_rfc6052)
				c->flags |= CACHE_F_RFC6052;
			if (d) {
				d->cache_entry = c;
				c->flags |= CACHE_F_REP_AGEOUT;
			}
			cflags = c->flags;
		}
		pthread_mutex_unlock(&gcfg.cache_mutex);
		if (c && fe) { fe->a4 = *addr4; fe->a6 = *addr6; fe->ts = t_now; fe->gen = gen; fe->flags = cflags; }
	}

	if (!gcfg.maps_immutable)
		pthread_mutex_unlock(&gcfg.map_mutex);
	return ERROR_NONE;
}

int map_ip6_to_ip4_hairpin(struct in_addr *addr4, const struct in6_addr *addr6)
{
	struct map6 *map6;
	struct map_static *s;
	struct map4 *m4;

	if (!gcfg.maps_immutable)
		pthread_mutex_lock(&gcfg.map_mutex);
	map6 = find_map6(addr6);
	if (!map6 || map6->type != MAP_TYPE_RFC6052) {
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_DROP;
	}
	if (extract_from_prefix(addr4, addr6, map6->prefix_len) < 0) {
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_DROP;
	}
	if (is_wkpf_private_violation(&map6->addr, addr4)) {
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_REJECT;
	}
	s = container_of(map6, struct map_static, map6);
	m4 = find_map4(addr4);
	if (!m4 || m4 == &s->map4) {
		if (!gcfg.maps_immutable)
			pthread_mutex_unlock(&gcfg.map_mutex);
		return ERROR_DROP;
	}
	if (!gcfg.maps_immutable)
		pthread_mutex_unlock(&gcfg.map_mutex);
	return ERROR_NONE;
}

static void report_ageout(struct cache_entry *c)
{
	struct map4 *m4;
	struct map_dynamic *d;

	m4 = find_map4(&c->addr4);
	if (!m4 || m4->type != MAP_TYPE_DYNAMIC_HOST)
		return;
	d = container_of(m4, struct map_dynamic, map4);
	if (d->cache_entry == c) {
		d->last_use = c->last_use;
		d->cache_entry = NULL;
	}
}

/**
 * @brief Perform periodic address cache maintenance
 *
 */
void addrmap_maint(void)
{
	struct list_head *entry, *next;
	struct cache_entry *c;

	/* report_ageout will need map mutex
	 * and we must acquire map before cache if both are required 
	 * to avoid any deadlock */
    pthread_mutex_lock(&gcfg.map_mutex);
	pthread_mutex_lock(&gcfg.cache_mutex);

	list_for_each_safe(entry, next, &gcfg.cache_active) {
		c = list_entry(entry, struct cache_entry, list);
		if (c->last_use + CACHE_MAX_AGE < now) {
			if (c->flags & CACHE_F_REP_AGEOUT)
				report_ageout(c);
			list_add(&c->list, &gcfg.cache_pool);
			list_del(&c->hash4);
			list_del(&c->hash6);
		}
	}
	pthread_mutex_unlock(&gcfg.cache_mutex);
	pthread_mutex_unlock(&gcfg.map_mutex);
}

/* Parse an entire replacement before publishing any map-file changes. */
static struct map_static *parse_map_entry(int line, char *v4, char *v6)
{
	struct map_static *m = calloc(1, sizeof(*m));
	if (!m) return NULL;
	char *addresses[2] = {v4, v6};
	int lengths[2] = {32, 128};
	for (int i = 0; i < 2; i++) {
		char *slash = strchr(addresses[i], '/');
		if (slash) {
			char *end;
			*slash++ = 0;
			errno = 0;
			long bits = strtol(slash, &end, 10);
			if (errno || !*slash || *end || bits < 0 || bits > lengths[i]) goto bad;
			lengths[i] = (int)bits;
		}
	}
	if (32 - lengths[0] > 128 - lengths[1] ||
		inet_pton(AF_INET, v4, &m->map4.addr) != 1 ||
		inet_pton(AF_INET6, v6, &m->map6.addr) != 1 ||
		calc_ip4_mask(&m->map4.mask, &m->map4.addr, lengths[0]) ||
		calc_ip6_mask(&m->map6.mask, &m->map6.addr, lengths[1]) ||
		(lengths[0] && validate_ip4_addr(&m->map4.addr) == ERROR_DROP) ||
		(lengths[1] && validate_ip6_addr(&m->map6.addr) < 0)) goto bad;
	m->map4.type = m->map6.type = MAP_TYPE_STATIC;
	m->map4.prefix_len = lengths[0];
	m->map6.prefix_len = lengths[1];
	m->origin = MAP_ORIGIN_MAPFILE;
	m->line_no = line;
	INIT_LIST_HEAD(&m->map4.list);
	INIT_LIST_HEAD(&m->map6.list);
	return m;
 bad:
	slog(LOG_ERR, "MAP-FILE: invalid mapping on line %d; keeping previous mappings\n", line);
	free(m);
	return NULL;
}

static int map6_overlaps(const struct map6 *a, const struct map6 *b)
{
	if (a->prefix_len == b->prefix_len)
		return IN6_ARE_ADDR_EQUAL(&a->addr, &b->addr);
	if (a->type == MAP_TYPE_STATIC && b->type == MAP_TYPE_STATIC)
		return 0;
	return IN6_IS_IN_NET(&a->addr, &b->addr, &b->mask) ||
		IN6_IS_IN_NET(&b->addr, &a->addr, &a->mask);
}

static int is_file_map4(const struct map4 *m)
{
	return m->type == MAP_TYPE_STATIC &&
		container_of(m, struct map_static, map4)->origin == MAP_ORIGIN_MAPFILE;
}

void addrmap_flush_cache_locked(void)
{
	struct list_head *entry, *next;

	list_for_each_safe(entry, next, &gcfg.cache_active) {
		struct cache_entry *c = list_entry(entry, struct cache_entry, list);
		if (c->flags & CACHE_F_REP_AGEOUT)
			report_ageout(c);
		c->flags = 0;
		list_del(&c->hash4);
		list_del(&c->hash6);
		list_add(&c->list, &gcfg.cache_pool);
	}
	addrmap_invalidate_front();
}

/* The staged pool has no leases yet. Its IPv4 range was checked in full,
 * but external IPv6 rules must also respect the leases we are retaining.
 * Caller holds map_mutex. */
int addrmap_file_conflicts_pool(struct config *target, struct dynamic_pool *pool)
{
	struct list_head *entry, *lease;
	list_for_each(entry, &target->map4_list) {
		struct map4 *m = list_entry(entry, struct map4, list);
		if (!is_file_map4(m))
			continue;
		struct map_static *file = container_of(m, struct map_static, map4);
		list_for_each(lease, &pool->mapped_list) {
			struct map_dynamic *d = list_entry(lease, struct map_dynamic, list);
			if (map6_overlaps(&file->map6, &d->map6))
				return 1;
		}
	}
	return 0;
}

static int validate_file_maps(struct config *target, struct list_head *staged)
{
	struct list_head *entry;
	list_for_each(entry, staged) {
		struct map_static *m = list_entry(entry, struct map_static, map4.list);
		int conflict = 0;
		struct list_head *fixed;
		list_for_each(fixed, &target->map4_list) {
			struct map4 *f = list_entry(fixed, struct map4, list);
			if (!is_file_map4(f) &&
			    ((f->prefix_len == m->map4.prefix_len &&
			      f->addr.s_addr == m->map4.addr.s_addr) ||
			     (f->type == MAP_TYPE_DYNAMIC_POOL &&
			      ((m->map4.addr.s_addr & f->mask.s_addr) == f->addr.s_addr ||
			       (f->addr.s_addr & m->map4.mask.s_addr) == m->map4.addr.s_addr)))) {
				conflict = 1;
				break;
			}
		}
		if (!conflict) {
			list_for_each(fixed, &target->map6_list) {
				struct map6 *f = list_entry(fixed, struct map6, list);
				int file = f->type == MAP_TYPE_STATIC &&
					container_of(f, struct map_static, map6)->origin == MAP_ORIGIN_MAPFILE;
				if (!file && map6_overlaps(f, &m->map6)) {
					conflict = 1;
					break;
				}
			}
		}
		if (conflict) {
			slog(LOG_ERR, "MAP-FILE: mapping conflict on line %d\n", m->line_no);
			return ERROR_REJECT;
		}
	}
	return ERROR_NONE;
}

/* Validation guarantees both inserts succeed. The intrusive lists do
 * not allocate memory during publication. */
static void publish_file_maps(struct config *target, struct list_head *staged)
{
	struct list_head *entry, *next;
	list_for_each_safe(entry, next, &target->map4_list) {
		struct map4 *m = list_entry(entry, struct map4, list);
		if (is_file_map4(m)) {
			struct map_static *s = container_of(m, struct map_static, map4);
			list_del(&s->map4.list);
			list_del(&s->map6.list);
			free(s);
		}
	}
	list_for_each_safe(entry, next, staged) {
		struct map_static *m = list_entry(entry, struct map_static, map4.list);
		list_del(entry);
		insert_map4_to(&target->map4_list, &m->map4, NULL);
		insert_map6_to(&target->map6_list, &m->map6, NULL);
	}
}

/* A staged configuration is private. A live replacement must validate and
 * publish under the same map lock, without holding it during file I/O. */
int addrmap_load_file(struct config *target, const char *path)
{
	if (!path[0]) return ERROR_NONE;
#ifdef ADDRMAP_TEST_HOOK
	extern FILE *addrmap_test_open_file(const char *path);
	FILE *in = addrmap_test_open_file(path);
#else
	FILE *in = fopen(path, "r");
#endif
	if (!in) {
		slog(LOG_ERR, "MAP-FILE: cannot open %s: %s\n", path, strerror(errno));
		return ERROR_REJECT;
	}
	LIST_HEAD(staged);
	char line[512];
	int lineno = 0, failed = 0;
	struct list_head *entry, *next;
	while (fgets(line, sizeof(line), in)) {
		lineno++;
		if (strlen(line) == sizeof(line) - 1) { failed = 1; break; }
		char *save, *args[4];
		int count = 0;
		for (char *tok = strtok_r(line, DELIM, &save); tok && *tok != '#';
			 tok = strtok_r(NULL, DELIM, &save)) {
			if (count == 4) { failed = 1; break; }
			args[count++] = tok;
		}
		if (failed) break;
		if (!count) continue;
		if (count != 3 || strcasecmp(args[0], "map")) { failed = 1; break; }
		struct map_static *m = parse_map_entry(lineno, args[1], args[2]);
		if (!m) { failed = 1; break; }
		/* Preserve the documented last-entry-wins behavior within the file.
		 * Conflicts with fixed/dynamic mappings reject the whole transaction. */
		list_for_each_safe(entry, next, &staged) {
			struct map_static *old = list_entry(entry, struct map_static, map4.list);
			if ((old->map4.prefix_len == m->map4.prefix_len &&
				 old->map4.addr.s_addr == m->map4.addr.s_addr) || map6_overlaps(&old->map6, &m->map6)) {
				list_del(entry);
				free(old);
			}
		}
		list_add_tail(&m->map4.list, &staged);
	}
	if (ferror(in)) failed = 1;
	if (fclose(in)) failed = 1;
	if (!failed) {
		int live = target == &gcfg;
		if (live)
			pthread_mutex_lock(&gcfg.map_mutex);
		failed = validate_file_maps(target, &staged) != ERROR_NONE;
		if (!failed) {
			if (live)
				pthread_mutex_lock(&gcfg.cache_mutex);
			publish_file_maps(target, &staged);
			if (live) {
				addrmap_flush_cache_locked();
				if (gcfg.dynamic_pool)
					gcfg.dynamic_pool->scan_exhausted = 0;
				pthread_mutex_unlock(&gcfg.cache_mutex);
			}
		}
		if (live)
			pthread_mutex_unlock(&gcfg.map_mutex);
	}
	list_for_each_safe(entry, next, &staged) {
		struct map_static *m = list_entry(entry, struct map_static, map4.list);
		list_del(entry);
		free(m);
	}
	if (failed) slog(LOG_ERR, "MAP-FILE: reload rejected near line %d; previous mappings retained\n", lineno);
	return failed ? ERROR_REJECT : ERROR_NONE;
}

int addrmap_reload(void)
{
	return addrmap_load_file(&gcfg, gcfg.map_file);
}
