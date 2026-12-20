/*
 *  dynamic.c -- dynamic address mapper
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

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "tayga.h"
#include <inttypes.h>
#include <limits.h>

#define MAP_FILE	"dynamic.map"

static struct map_dynamic *alloc_map_dynamic(const struct in6_addr *addr6,
		const struct in_addr *addr4, struct free_addr *f)
{
	struct map_dynamic *d;
	uint32_t a = ntohl(addr4->s_addr);

	d = (struct map_dynamic *)malloc(sizeof(struct map_dynamic));
	if (!d) {
		slog(LOG_CRIT, "Unable to allocate memory\n");
		return NULL;
	}
	memset(d, 0, sizeof(struct map_dynamic));
	INIT_LIST_HEAD(&d->list);

	d->map4.type = MAP_TYPE_DYNAMIC_HOST;
	d->map4.addr = *addr4;
	d->map4.prefix_len = 32;
	calc_ip4_mask(&d->map4.mask, NULL, 32);
	INIT_LIST_HEAD(&d->map4.list);

	d->map6.type = MAP_TYPE_DYNAMIC_HOST;
	d->map6.addr = *addr6;
	d->map6.prefix_len = 128;
	calc_ip6_mask(&d->map6.mask, NULL, 128);
	INIT_LIST_HEAD(&d->map6.list);

	d->free.addr = a;
	d->free.count = f->count - (a - f->addr);
	f->count = a - f->addr - 1;
	INIT_LIST_HEAD(&d->free.list);
	list_add(&d->free.list, &f->list);

	return d;
}

static int move_to_mapped(struct map_dynamic *d, struct dynamic_pool *pool)
{
	if (insert_map4(&d->map4, NULL) < 0 || insert_map6(&d->map6, NULL) < 0) {
		list_del(&d->map4.list);
		dynamic_evict_lease(pool, d);
		return ERROR_REJECT;
	}
	list_add(&d->list, &pool->mapped_list);
	return ERROR_NONE;
}

static void move_to_dormant(struct map_dynamic *d, struct dynamic_pool *pool)
{
	addrmap_invalidate_front();
	struct list_head *entry;
	struct map_dynamic *s;

	list_del(&d->map4.list);
	list_del(&d->map6.list);

	if (list_empty(&pool->dormant_list)) {
		list_add_tail(&d->list, &pool->dormant_list);
		return;
	}

	s = list_entry(pool->dormant_list.prev, struct map_dynamic, list);
	if (s->last_use >= d->last_use) {
		list_add_tail(&d->list, &pool->dormant_list);
		return;
	}

	list_for_each(entry, &pool->dormant_list) {
		s = list_entry(entry, struct map_dynamic, list);
		if (s->last_use < d->last_use)
			break;
	}
	list_add_tail(&d->list, entry);
}

static void print_dyn_change(char *str, struct map_dynamic *d)
{
	char addrbuf4[INET_ADDRSTRLEN];
	char addrbuf6[INET6_ADDRSTRLEN];

	inet_ntop(AF_INET, &d->map4.addr, addrbuf4, sizeof(addrbuf4));
	inet_ntop(AF_INET6, &d->map6.addr, addrbuf6, sizeof(addrbuf6));
	/* Log dynamic assignment changes */
	if(gcfg.log_opts & LOG_OPT_DYN) {
		slog(LOG_INFO, "DYN: [%s] [%s]->[%s]\n",str,addrbuf4, addrbuf6);
	}
}

struct map6 *assign_dynamic(const struct in6_addr *addr6)
{
	struct dynamic_pool *pool;
	struct list_head *entry;
	struct free_addr *f;
	uint32_t i, base, max;
	struct in_addr addr4;
	struct map4 *m4;
	struct map_dynamic *d;

	pool = gcfg.dynamic_pool;
	if (!pool)
		return NULL;

	list_for_each(entry, &pool->dormant_list) {
		d = list_entry(entry, struct map_dynamic, list);
		if (IN6_ARE_ADDR_EQUAL(addr6, &d->map6.addr)) {
			print_dyn_change("reactivated", d);
			goto activate;
		}
	}

	base = 0;
	max = UINT32_MAX >> pool->map4.prefix_len;

	for (i = 0; i < 4; ++i) {
		base += addr6->s6_addr32[i];
		while (base & ~max)
			base = (base & max) +
				(base >> (32 - pool->map4.prefix_len));
	}

	/* Search both halves of the circular range. Walk free runs rather than
	 * individual addresses, and skip entire static overrides. Wide bounds
	 * avoid wrapping at the end of the IPv4 address space. */
	if (pool->free_count > 0 && !pool->scan_exhausted) {
		uint64_t first = pool->free_head.addr | (base & max);
		for (int pass = 0; pass < 2; ++pass) {
			uint64_t low = pass ? pool->free_head.addr : first;
			uint64_t high = pass ? first : (uint64_t)pool->free_head.addr + max + 1;
			list_for_each(entry, &pool->free_list) {
				f = list_entry(entry, struct free_addr, list);
				uint64_t addr = (uint64_t)f->addr + 1;
				uint64_t end = (uint64_t)f->addr + f->count + 1;
				if (addr < low) addr = low;
				if (end > high) end = high;
				while (addr < end) {
					addr4.s_addr = htonl((uint32_t)addr);
					m4 = find_map4(&addr4);
					if (m4 == &pool->map4) {
						d = alloc_map_dynamic(addr6, &addr4, f);
						if (!d) return NULL;
						if (pool->free_count > 0)
							pool->free_count--;
						print_dyn_change("assigned", d);
						gcfg.map_write_pending = 1;
						goto activate;
					}
					if (!m4) break;
					addr = (uint64_t)(ntohl(m4->addr.s_addr) |
							~ntohl(m4->mask.s_addr)) + 1;
				}
			}
		}
		pool->scan_exhausted = 1;
	}

	time_t cur = atomic_load_explicit(&now, memory_order_relaxed);
	int should_log = (pool->last_exhaust_log == 0 || cur < pool->last_exhaust_log ||
			  cur - pool->last_exhaust_log >= 10);

	if (list_empty(&pool->dormant_list)) {
		if (should_log) {
			pool->last_exhaust_log = cur;
			slog(LOG_WARNING, "Dynamic pool exhausted: no free or dormant addresses available\n");
		}
		return NULL;
	}

	d = list_entry(pool->dormant_list.prev, struct map_dynamic, list);
	if (should_log) {
		pool->last_exhaust_log = cur;
		slog(LOG_NOTICE, "Dynamic pool exhausted: reassigning dormant lease (idle %ld s)\n",
		     (long)(cur - d->last_use));
	}
	d->map6.addr = *addr6;
	print_dyn_change("reassigned", d);
	gcfg.map_write_pending = 1;

activate:
	if (move_to_mapped(d, pool) != ERROR_NONE)
		return NULL;
	return &d->map6;
}

static void load_map(struct dynamic_pool *pool, const struct in6_addr *addr6,
		const struct in_addr *addr4, time_t last_use)
{
	struct list_head *entry;
	struct free_addr *f;
	uint32_t addr;
	struct map4 *m4;
	struct map_dynamic *d;
	char addrbuf4[INET_ADDRSTRLEN];
	char addrbuf6[INET6_ADDRSTRLEN];

	if (pool->map4.addr.s_addr != (addr4->s_addr &
					pool->map4.mask.s_addr)) {
		inet_ntop(AF_INET, addr4, addrbuf4, sizeof(addrbuf4));
		slog(LOG_NOTICE, "Ignoring map for %s from %s/%s that lies "
				"outside dynamic pool prefix\n", addrbuf4,
				gcfg.data_dir, MAP_FILE);
		return;
	}
	m4 = find_map4(addr4);
	if (m4 != &pool->map4) {
		inet_ntop(AF_INET, addr4, addrbuf4, sizeof(addrbuf4));
		slog(LOG_NOTICE, "Ignoring map for %s from %s/%s that "
				"conflicts with statically-configured map\n",
				addrbuf4, gcfg.data_dir, MAP_FILE);
		return;
	}
	if (validate_ip6_addr(addr6) < 0) {
		inet_ntop(AF_INET, addr4, addrbuf4, sizeof(addrbuf4));
		inet_ntop(AF_INET6, addr6, addrbuf6, sizeof(addrbuf6));
		slog(LOG_NOTICE, "Ignoring map for %s from %s/%s with "
				"invalid IPv6 address %s\n", addrbuf4,
				gcfg.data_dir, MAP_FILE, addrbuf6);
		return;
	}
	if (find_map6(addr6)) {
		inet_ntop(AF_INET6, addr6, addrbuf6, sizeof(addrbuf6));
		slog(LOG_NOTICE, "Ignoring map for %s from %s/%s that "
				"conflicts with statically-configured map\n",
				addrbuf6, gcfg.data_dir, MAP_FILE);
		return;
	}
	addr = ntohl(addr4->s_addr);
	f = NULL;
	list_for_each(entry, &pool->free_list) {
		struct free_addr *cand = list_entry(entry, struct free_addr, list);
		if (cand->addr + cand->count >= addr) {
			f = cand;
			break;
		}
	}
	if (!f || f->addr >= addr) {
		inet_ntop(AF_INET, addr4, addrbuf4, sizeof(addrbuf4));
		slog(LOG_NOTICE, "Ignoring duplicate map for %s from %s/%s\n",
				addrbuf4, gcfg.data_dir, MAP_FILE);
		return;
	}
	d = alloc_map_dynamic(addr6, addr4, f);
	if (!d)
		return;
	if (pool->free_count > 0)
		pool->free_count--;
	d->last_use = last_use;
	move_to_dormant(d, pool);
}

/* "dynamic.map.XXXXXX" files are left behind when the daemon is killed or
 * loses power between mkstemp() and rename(); nothing else removes them. */
static void remove_stale_map_tmp(void)
{
	DIR *d = opendir(".");
	if (!d)
		return;
	struct dirent *e;
	while ((e = readdir(d)))
		if (!strncmp(e->d_name, "dynamic.map.", 12) && strlen(e->d_name) == 18)
			(void)unlink(e->d_name);
	closedir(d);
}

void load_dynamic(struct dynamic_pool *pool)
{
	FILE *in;
	char line[512];
	char *s4, *s6, *stime, *end, *tokptr;
	struct in_addr addr4;
	struct in6_addr addr6;
	time_t last_use;
	struct list_head *entry;
	struct map_dynamic *d;
	int count = 0;

	if (!pool)
		return;

	remove_stale_map_tmp();

	/* The file stores wall-clock epoch seconds; the runtime uses a
	 * monotonic tick.  Convert via the age of each entry. */
	time_t wall_now = time(NULL);
	atomic_store_explicit(&now, tayga_mono_sec(), memory_order_relaxed);
	time_t mono_now = atomic_load_explicit(&now, memory_order_relaxed);

	int map_fd = open(MAP_FILE, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (map_fd < 0) {
		if (errno != ENOENT)
			slog(LOG_ERR, "Unable to open %s/%s, ignoring: %s\n",
					gcfg.data_dir, MAP_FILE,
					strerror(errno));
		return;
	}
	struct stat map_st;
	if (fstat(map_fd, &map_st) < 0 || !S_ISREG(map_st.st_mode)) {
		slog(LOG_ERR, "Refusing non-regular %s/%s, ignoring\n",
				gcfg.data_dir, MAP_FILE);
		close(map_fd);
		return;
	}
	in = fdopen(map_fd, "r");
	if (!in) {
		slog(LOG_ERR, "Unable to open %s/%s, ignoring: %s\n",
				gcfg.data_dir, MAP_FILE,
				strerror(errno));
		close(map_fd);
		return;
	}
	while (fgets(line, sizeof(line), in)) {
		if (strlen(line) + 1 == sizeof(line)) {
			slog(LOG_ERR, "Ignoring oversized line in %s/%s\n",
					gcfg.data_dir, MAP_FILE);
			continue;
		}
		s4 = strtok_r(line, DELIM, &tokptr);
		if (!s4 || *s4 == '#')
			continue;
		s6 = strtok_r(NULL, DELIM, &tokptr);
		if (!s6)
			goto malformed;
		stime = strtok_r(NULL, DELIM, &tokptr);
		if (!stime)
			goto malformed;
		end = strtok_r(NULL, DELIM, &tokptr);
		if (end)
			goto malformed;
		if (!inet_pton(AF_INET, s4, &addr4) ||
				!inet_pton(AF_INET6, s6, &addr6))
			goto malformed;
#if LONG_MAX == INT64_MAX
		last_use = strtol(stime, &end, 10);
#elif LLONG_MAX == INT64_MAX
		last_use = strtoll(stime, &end, 10);
#else
#  error Either long or long long must be 64 bits
#endif
		if (last_use <= 0 || *end)
			goto malformed;
		last_use = mono_now - (wall_now - last_use);	/* future dates stay in the future */
		load_map(pool, &addr6, &addr4, last_use);
		continue;
malformed:
		slog(LOG_ERR, "Ignoring malformed line in %s/%s\n",
				gcfg.data_dir, MAP_FILE);
	}
	fclose(in);

	last_use = 0;
	list_for_each(entry, &pool->dormant_list) {
		d = list_entry(entry, struct map_dynamic, list);
		if (d->last_use > last_use)
			last_use = d->last_use;
		print_dyn_change("loaded",d);
		++count;
	}
	slog(LOG_INFO, "Loaded %d dynamic %s from %s/%s\n", count,
			count == 1 ? "map" : "maps",
			gcfg.data_dir, MAP_FILE);
	if (last_use > now) {
		slog(LOG_NOTICE, "Note: maps in %s/%s are dated in the future\n",
				gcfg.data_dir, MAP_FILE);
		list_for_each(entry, &pool->dormant_list) {
			d = list_entry(entry, struct map_dynamic, list);
			d->last_use = now - gcfg.dyn_min_lease;
		}
	} else {
		/* Activation moves the lease or frees it on an insertion conflict. */
		struct list_head *next;
		list_for_each_safe(entry, next, &pool->dormant_list) {
			d = list_entry(entry, struct map_dynamic, list);
			if (d->last_use + gcfg.dyn_min_lease < now)
				break;
			move_to_mapped(d, pool);
		}
	}
}

struct dynamic_snapshot {
	struct in_addr addr4;
	struct in6_addr addr6;
	time_t last_use;
};

static int write_to_file(const struct dynamic_snapshot *rows, size_t count, time_t written_at)
{
	/* Mapping database lists client addresses: owner-only, durable. */
	char tmp_name[] = "dynamic.map.XXXXXX";
	int fd = mkstemp(tmp_name);
	if (fd < 0) return -1;
	if (fchmod(fd, 0600) < 0) { int saved = errno; close(fd); unlink(tmp_name); errno = saved; return -1; }
	FILE *out = fdopen(fd, "w");
	if (!out) { close(fd); unlink(tmp_name); return -1; }
	/* written_at and row times are in the monotonic domain: convert to
	 * wall-clock epoch for the on-disk format (unchanged). */
	time_t wall_now = time(NULL);
	struct tm tm;
	char timestamp[64];
	gmtime_r(&wall_now, &tm);
	strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S UTC", &tm);
	fprintf(out, "### tayga dynamic map database\n### Last written: %s\n\n", timestamp);
	for (size_t i = 0; i < count; i++) {
		char v4[INET_ADDRSTRLEN], v6[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET, &rows[i].addr4, v4, sizeof(v4));
		inet_ntop(AF_INET6, &rows[i].addr6, v6, sizeof(v6));
		fprintf(out, "%s\t%s\t%" PRId64 "\n", v4, v6,
				(int64_t)(wall_now - (written_at - rows[i].last_use)));
	}
	int failed = fflush(out) != 0 || ferror(out) || fsync(fileno(out)) != 0;
	if (fclose(out)) failed = 1;
	if (failed || rename(tmp_name, MAP_FILE)) {
		unlink(tmp_name);
		return -1;
	}
	/* Persist the rename itself so a power cut cannot leave an empty file. */
	int dfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0) return -1;
	int result = fsync(dfd);
	int saved = errno;
	close(dfd);
	errno = saved;
	return result;
}

void dynamic_maint(struct dynamic_pool *pool, int shutdown)
{
	struct list_head *entry, *next;
	struct map_dynamic *d;
	struct free_addr *f;

	/* Acquire map mutex */
	pthread_mutex_lock(&gcfg.map_mutex);

	list_for_each_safe(entry, next, &pool->mapped_list) {
		d = list_entry(entry, struct map_dynamic, list);
		if (d->cache_entry)
			continue;
		if (d->last_use + gcfg.dyn_min_lease < now) {
			print_dyn_change("dormant", d);
			move_to_dormant(d, pool);
		}
	}
	/* Walk the dormant list from its oldest end.  The next candidate is
	 * read before the current entry is freed. */
	for (entry = pool->dormant_list.prev, next = entry->prev;
			entry != &pool->dormant_list;
			entry = next, next = entry->prev) {
		d = list_entry(entry, struct map_dynamic, list);
		if (d->last_use + gcfg.dyn_max_lease >= now)
			break;
		f = list_entry(d->free.list.prev, struct free_addr, list);
		f->count += d->free.count + 1;
		pool->free_count++;
		pool->scan_exhausted = 0;
		list_del(&d->free.list);
		list_del(&d->list);
		/* d came from the dormant list, never from the mapped list;
		 * this tells the analyzer the two circular lists are disjoint. */
		assert(pool->mapped_list.next != &d->list);
		free(d);
	}

	/* Snapshot under map -> cache locks, then perform disk I/O without either.
	 * Clearing pending before unlocking preserves new changes during the write. */
	struct dynamic_snapshot *rows = NULL;
	size_t count = 0, used = 0;
	time_t observed_time = atomic_load_explicit(&now, memory_order_relaxed);
	int write_maps = gcfg.data_dir[0] && (shutdown || gcfg.map_write_pending ||
		gcfg.last_map_write + gcfg.max_commit_delay < observed_time ||
		gcfg.last_map_write > observed_time);
	if (write_maps) {
		list_for_each(entry, &pool->mapped_list) count++;
		list_for_each(entry, &pool->dormant_list) count++;
		rows = calloc(count ? count : 1, sizeof(*rows));
		if (!rows) {
			write_maps = 0;
			gcfg.map_write_pending = 1;
			slog(LOG_ERR, "Unable to allocate dynamic mapping snapshot\n");
		}
		else {
			pthread_mutex_lock(&gcfg.cache_mutex);
			struct list_head *heads[] = {&pool->mapped_list, &pool->dormant_list};
			for (int i = 0; i < 2; i++) list_for_each(entry, heads[i]) {
				d = list_entry(entry, struct map_dynamic, list);
				rows[used++] = (struct dynamic_snapshot){d->map4.addr, d->map6.addr,
					d->cache_entry ? d->cache_entry->last_use : d->last_use};
			}
			pthread_mutex_unlock(&gcfg.cache_mutex);
			gcfg.map_write_pending = 0;
		}
	}
	pthread_mutex_unlock(&gcfg.map_mutex);
	if (write_maps) {
		int failed = write_to_file(rows, used, observed_time);
		pthread_mutex_lock(&gcfg.map_mutex);
		if (failed) {
			gcfg.map_write_pending = 1;
			slog(LOG_ERR, "Unable to save dynamic mappings: %s\n", strerror(errno));
		} else gcfg.last_map_write = observed_time;
		pthread_mutex_unlock(&gcfg.map_mutex);
	}
	free(rows);
}

void dynamic_get_stats(uint32_t *mapped, uint32_t *dormant, uint32_t *free_addrs)
{
	uint32_t m = 0, d = 0, f = 0;
	struct list_head *entry;

	pthread_mutex_lock(&gcfg.map_mutex);
	const struct dynamic_pool *pool = gcfg.dynamic_pool;
	if (pool) {
		list_for_each(entry, &pool->mapped_list)
			m++;
		list_for_each(entry, &pool->dormant_list)
			d++;
		list_for_each(entry, &pool->free_list) {
			struct free_addr *fa = list_entry(entry, struct free_addr, list);
			f += fa->count;
		}
	}
	pthread_mutex_unlock(&gcfg.map_mutex);

	if (mapped)
		*mapped = m;
	if (dormant)
		*dormant = d;
	if (free_addrs)
		*free_addrs = f;
}

void dynamic_evict_lease(struct dynamic_pool *pool, struct map_dynamic *d)
{
	struct free_addr *f;

	if (!pool || !d)
		return;
	f = list_entry(d->free.list.prev, struct free_addr, list);
	f->count += d->free.count + 1;
	pool->free_count++;
	pool->scan_exhausted = 0;
	list_del(&d->free.list);
	list_del(&d->list);
	gcfg.map_write_pending = 1;
	free(d);
}

void dynamic_free_pool(struct dynamic_pool *pool)
{
	struct list_head *entry, *next;

	if (!pool)
		return;
	list_for_each_safe(entry, next, &pool->mapped_list) {
		struct map_dynamic *d = list_entry(entry, struct map_dynamic, list);
		list_del(&d->map4.list);
		list_del(&d->map6.list);
		list_del(&d->free.list);
		list_del(&d->list);
		free(d);
	}
	list_for_each_safe(entry, next, &pool->dormant_list) {
		struct map_dynamic *d = list_entry(entry, struct map_dynamic, list);
		list_del(&d->free.list);
		list_del(&d->list);
		free(d);
	}
	free(pool);
}

