/*
 *  tayga.c -- main server code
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

#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sched.h>
#endif
#include "tayga.h"
#include "stats.h"
#include "gso.h"
#include "experimental_io.h"

#include <stdarg.h>
#include <signal.h>
#include <getopt.h>
#include <pwd.h>
#include <grp.h>
#include <stdatomic.h>
#include <limits.h>
#include <sys/stat.h>
#include <stdbool.h>

_Atomic time_t now;
struct tayga_runtime grt = { .pidfd = -1 };
static const char *progname;
static int signalfds[2];
static _Atomic bool g_shutdown = false;
static _Atomic bool g_tun_io_failure = false;
#ifdef __linux__
static uint8_t *worker_buffers[MAX_WORKERS];
static atomic_int worker_start_gate = 0;
static atomic_int workers_ready = 0;
static atomic_bool reload_requested = false;
static pthread_mutex_t reload_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t reload_cond = PTHREAD_COND_INITIALIZER;
static int reload_active_workers;
static int reload_parked_workers;

/* Workers acknowledge only between complete packet-processing iterations.
 * Static lookups can stay lock-free while reload has exclusive access. */
static void pause_workers_for_reload(void)
{
	pthread_mutex_lock(&reload_mutex);
	atomic_store_explicit(&reload_requested, true, memory_order_release);
	for (int i = 0; i < grt.created_workers; i++)
		pthread_kill(gcfg.threads[i], SIGURG);
	while (reload_parked_workers != reload_active_workers)
		pthread_cond_wait(&reload_cond, &reload_mutex);
}

static void resume_workers_after_reload(void)
{
	atomic_store_explicit(&reload_requested, false, memory_order_release);
	pthread_cond_broadcast(&reload_cond);
	pthread_mutex_unlock(&reload_mutex);
}

static void worker_check_reload(void)
{
	if (!atomic_load_explicit(&reload_requested, memory_order_acquire))
		return;
	pthread_mutex_lock(&reload_mutex);
	reload_parked_workers++;
	pthread_cond_broadcast(&reload_cond);
	while (atomic_load_explicit(&reload_requested, memory_order_relaxed))
		pthread_cond_wait(&reload_cond, &reload_mutex);
	reload_parked_workers--;
	pthread_mutex_unlock(&reload_mutex);
}
#endif

static void tun_io_fail(const char *where, int error)
{
	slog(LOG_ERR, "%s: %s; stopping TAYGA\n", where, strerror(error));
	atomic_store_explicit(&g_tun_io_failure, true, memory_order_relaxed);
	atomic_store_explicit(&g_shutdown, true, memory_order_relaxed);
}

void usage(int code) {
	FILE *out = code == 0 ? stdout : stderr;
	fprintf(out,
			"TAYGA version %s\n"
			"Usage:\n"
			"%s [-c|--config CONFIGFILE] [-d|--debug] [-n|--nodetach]\n"
			"       [-u|--user USERID] [-g|--group GROUPID] [-r|--chroot] [-p|--pidfile PIDFILE]\n"
			"       [--syslog|--stdout|--journal]\n"
			"%s --mktun [-c|--config CONFIGFILE]\n"
			"%s --rmtun [-c|--config CONFIGFILE]\n"
			"       [-u|--user USERID] [-g|--group GROUPID] [-r|--chroot] [-p|--pidfile PIDFILE]\n\n"
			"--config FILE      : Read configuration options from FILE\n"
			"--debug, -d        : Enable debug messages (implies --nodetach and --stdout)\n"
			"--nodetach         : Do not fork the process\n"
			"--syslog           : Log messages to syslog (default)\n"
			"--stdout           : Log messages to stdout\n"
			"--journal          : Log messages to the systemd journal\n"
			"--user USERID      : Set uid to USERID after initialization\n"
			"--group GROUPID    : Set gid to GROUPID after initialization\n"
			"--chroot           : chroot() to data-dir (specified in config file)\n"
			"--pidfile FILE     : Write process ID of daemon to FILE\n"
			"--mktun            : Create the persistent TUN interface\n"
			"--rmtun            : Remove the persistent TUN interface\n"
			"--tun-offload MODE : Offload mode: off, tcp, udp, or auto (default: auto; UDP then TCP fallback)\n"
			"--check-offload    : Check kernel TUN offload support and exit\n"
			"--check-config     : Validate configuration without changing system state\n"
			"--tun-steering MODE: kernel (default) or flows (eBPF requires a fresh disposable Linux TUN)\n"
			"--dispatch MODE    : kernel (default) or experimental flows (1..8 workers, static mappings)\n"
			"--packet-io MODE   : sync (default) or experimental uring TX (WITH_URING=1)\n"
			"--runtime-dir DIR  : Runtime files directory (default /run; TAYGA_RUNTIME_DIR)\n"
			"--status-file FILE : Instance status path (TAYGA_STATUS_FILE)\n"
			"--metrics-file FILE: Also write Prometheus text metrics to FILE (TAYGA_METRICS_FILE)\n"
			"--help, -h         : Show this help message\n",
		TAYGA_VERSION, progname, progname, progname);
	exit(code);
}

/* Used during argument parsing, before logging is setup */
__attribute__((format(printf, 1, 2)))
void die(const char *format, ...) {
	va_list ap;
	va_start(ap, format);
	vfprintf(stderr, format, ap);
	va_end(ap);
	putc('\n', stderr);
	exit(1);
}

static void normalize_abs_path(const char *in, char *out, size_t out_sz)
{
	size_t o = 0;
	out[o++] = '/';
	const char *p = in;
	while (*p && o + 1 < out_sz) {
		while (*p == '/') p++;
		if (!*p) break;
		const char *seg = p;
		while (*p && *p != '/') p++;
		size_t len = (size_t)(p - seg);
		if (len == 1 && seg[0] == '.') continue;
		if (len == 2 && seg[0] == '.' && seg[1] == '.') {
			while (o > 1 && out[o - 1] != '/') o--;
			if (o > 1) o--;
			continue;
		}
		if (o > 1 && o + 1 < out_sz) out[o++] = '/';
		size_t copy = len < (out_sz - 1 - o) ? len : (out_sz - 1 - o);
		memcpy(out + o, seg, copy);
		o += copy;
	}
	out[o] = '\0';
}

static bool resolve_parent_join(const char *path, char *out, size_t out_sz)
{
	const char *slash = strrchr(path, '/');
	if (!slash) return false;
	char dir[768];
	size_t dl = slash == path ? 1 : (size_t)(slash - path);
	if (dl >= sizeof(dir)) return false;
	memcpy(dir, path, dl);
	dir[dl] = '\0';
	char real_dir[PATH_MAX];
	if (!realpath(dir, real_dir)) return false;
	int n = strcmp(real_dir, "/") == 0
		? snprintf(out, out_sz, "/%s", slash + 1)
		: snprintf(out, out_sz, "%s/%s", real_dir, slash + 1);
	return n > 0 && (size_t)n < out_sz;
}

static bool same_destination_path(const char *a, const char *b)
{
	char na[768], nb[768];
	normalize_abs_path(a, na, sizeof(na));
	normalize_abs_path(b, nb, sizeof(nb));
	if (!strcmp(na, nb))
		return true;
	char ra[PATH_MAX], rb[PATH_MAX];
	if (resolve_parent_join(na, ra, sizeof(ra)) &&
	    resolve_parent_join(nb, rb, sizeof(rb)) && !strcmp(ra, rb))
		return true;
	struct stat sa, sb;
	return stat(a, &sa) == 0 && stat(b, &sb) == 0 &&
	       sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static void signal_handler(int signal)
{
	(void)!write(signalfds[1], &signal, sizeof(signal));
}

static void noop_signal_handler(int signal)
{
	(void)signal;
}

static void signal_setup(void)
{
	struct sigaction act;

	if (pipe(signalfds) < 0) {
		slog(LOG_INFO, "unable to create signal pipe, aborting: %s\n",
				strerror(errno));
		exit(1);
	}
	if(set_nonblock(signalfds[0])) exit(1);
	if(set_nonblock(signalfds[1])) exit(1);
	memset(&act, 0, sizeof(act));
	act.sa_handler = signal_handler;
	sigaction(SIGINT, &act, NULL);
	sigaction(SIGHUP, &act, NULL);
	sigaction(SIGUSR1, &act, NULL);
	sigaction(SIGUSR2, &act, NULL);
	sigaction(SIGQUIT, &act, NULL);
	sigaction(SIGTERM, &act, NULL);
	act.sa_handler = noop_signal_handler;
	sigaction(SIGURG, &act, NULL);
}


static void signal_read(void)
{
	int ret, sig;

	for (;;) {
		/* Read from signalfd and check for read errors */
		ret = read(signalfds[0], &sig, sizeof(sig));
		if (ret < 0) {
			if (errno == EAGAIN)
				return;
			slog(LOG_CRIT, "got error %s from signalfd\n",
					strerror(errno));
			exit(1);
		}
		if (ret == 0) {
			slog(LOG_CRIT, "signal fd was closed\n");
			exit(1);
		}
		/* If we got SIGHUP, then reload configuration */
		if (sig == SIGHUP) {
			slog(LOG_INFO, "Received SIGHUP, reloading configuration\n");
			int reload_result = ERROR_REJECT;
			/* A chroot or privilege drop may leave only map-file readable.
			 * Never retry a rejected transaction against the old config. */
			if (gcfg.map_file[0] && (!grt.conffile || access(grt.conffile, R_OK))) {
				if (addrmap_reload() != ERROR_NONE)
					slog(LOG_WARNING, "Map-only reload failed; retaining previous mappings\n");
				continue;
			}
			if (grt.conffile) {
#ifdef __linux__
				pause_workers_for_reload();
#endif
				reload_result = config_reload(grt.conffile);
#ifdef __linux__
				resume_workers_after_reload();
#endif
			}
			if (reload_result == ERROR_NONE) {
				slog(LOG_INFO, "Configuration reloaded successfully\n");
				if (gcfg.dynamic_pool)
					dynamic_maint(gcfg.dynamic_pool, 1);
			} else {
				slog(LOG_WARNING, "Configuration reload failed; retaining previous mappings\n");
			}
			continue;
		}
		/* If we got SIGUSR2, dump statistics without exiting */
		if(sig == SIGUSR2) {
			slog(LOG_NOTICE, "Received SIGUSR2, reporting statistics\n");
			stats_sync_workers(NULL, NULL);
			stats_dump();
			if (gcfg.tun_offload_effective != TUN_OFFLOAD_OFF) {
				gso_dump_stats();
			}
			telemetry_write_status("running");
			continue;
		}
		/* For any other signal prepare to exit cleanly */
		slog(LOG_NOTICE, "Exiting on signal %d\n", sig);
		atomic_store_explicit(&g_shutdown, true, memory_order_relaxed);
		break;
	}
}

static void print_op_info(void)
{
	struct list_head *entry;
	struct map4 *s4;
	struct map6 *s6;
	struct map6 *m6;
	struct map_static *s;
	char addrbuf[INET6_ADDRSTRLEN];
	static const char * map_types[] = MAP_TYPE_LIST;
	static const char * map_origins[] = MAP_ORIGIN_LIST;
	unsigned int type, origin;

	inet_ntop(AF_INET, &gcfg.local_addr4, addrbuf, sizeof(addrbuf));
	slog(LOG_INFO, "TAYGA's IPv4 address: %s\n", addrbuf);
	inet_ntop(AF_INET6, &gcfg.local_addr6, addrbuf, sizeof(addrbuf));
	slog(LOG_INFO, "TAYGA's IPv6 address: %s\n", addrbuf);
	m6 = NULL;
	list_for_each(entry, &gcfg.map6_list) {
		s6 = list_entry(entry, struct map6, list);
		if (s6->type == MAP_TYPE_RFC6052) {
			m6 = s6;
			break;
		}
	}
	if (m6) {
		inet_ntop(AF_INET6, &m6->addr, addrbuf, sizeof(addrbuf));
		slog(LOG_INFO, "NAT64 prefix: %s/%d\n",
				addrbuf, m6->prefix_len);
		if (m6->addr.s6_addr32[0] == WKPF
			&& !m6->addr.s6_addr32[1]
			&& !m6->addr.s6_addr32[2]
			&& gcfg.wkpf_strict)
			slog(LOG_NOTICE, "Note: traffic between IPv6 hosts and "
					"private IPv4 addresses (i.e. to/from "
					"64:ff9b::10.0.0.0/104, "
					"64:ff9b::192.168.0.0/112, etc) "
					"will be dropped.  Use a translation "
					"prefix within your organization's "
					"IPv6 address space instead of "
					"64:ff9b::/96 if you need your "
					"IPv6 hosts to communicate with "
					"private IPv4 addresses.\n");
	}
	if (gcfg.dynamic_pool) {
		inet_ntop(AF_INET, &gcfg.dynamic_pool->map4.addr,
				addrbuf, sizeof(addrbuf));
		slog(LOG_INFO, "Dynamic pool: %s/%d\n", addrbuf,
				gcfg.dynamic_pool->map4.prefix_len);
		if (!gcfg.data_dir[0])
			slog(LOG_NOTICE, "Note: dynamically-assigned mappings "
					"will not be saved across restarts.  "
					"Specify data-dir in config if you would "
					"like dynamic mappings to be "
					"persistent.\n");
	}

	slog(LOG_DEBUG,"Map4 List:\n");
	list_for_each(entry, &gcfg.map4_list) {
		s4 = list_entry(entry, struct map4, list);
		type = (unsigned int)s4->type;
		type = (type > MAP_TYPE_MAX) ? MAP_TYPE_MAX : type;
		if(s4->type == MAP_TYPE_STATIC) {
			s = container_of(s4, struct map_static, map4);
			origin = (unsigned int)s->origin;
			origin = (origin > MAP_ORIGIN_MAX) ? MAP_ORIGIN_MAX : origin;
			slog(LOG_DEBUG,"Entry %s/%d type %s origin %s line-no %d\n",
				inet_ntop(AF_INET,&s4->addr,addrbuf,sizeof(addrbuf)),
				s4->prefix_len,
				map_types[type],
				map_origins[origin],
				s->line_no);
		} else {
			slog(LOG_DEBUG,"Entry %s/%d type %s\n",
				inet_ntop(AF_INET,&s4->addr,addrbuf,sizeof(addrbuf)),
				s4->prefix_len,map_types[type]);
		}
	}
	slog(LOG_DEBUG,"Map6 List:\n");
	list_for_each(entry, &gcfg.map6_list) {
		s6 = list_entry(entry, struct map6, list);
		type = (unsigned int)s6->type;
		type = (type > MAP_TYPE_MAX) ? MAP_TYPE_MAX : type;
		if(s6->type == MAP_TYPE_STATIC) {
			s = container_of(s6, struct map_static, map6);
			origin = (unsigned int)s->origin;
			origin = (origin > MAP_ORIGIN_MAX) ? MAP_ORIGIN_MAX : origin;
			slog(LOG_DEBUG,"Entry %s/%d type %s origin %s line-no %d\n",
				inet_ntop(AF_INET6,&s6->addr,addrbuf,sizeof(addrbuf)),
				s6->prefix_len,
				map_types[type],
				map_origins[origin],
				s->line_no);
		} else {
			slog(LOG_DEBUG,"Entry %s/%d type %s\n",
				inet_ntop(AF_INET6,&s6->addr,addrbuf,sizeof(addrbuf)),
				s6->prefix_len,map_types[type]);			
		}
	}
}

/* Worker thread for multiqueue tun interface */
#ifdef __linux__
static void * worker(void * arg)
{
	int idx = *(int *)arg;
	uint8_t *recv_buf = worker_buffers[idx];
	stats_thread_init(idx);
	if (gcfg.worker_affinity) {
		cpu_set_t allowed, one;
		if (!sched_getaffinity(0, sizeof(allowed), &allowed)) {
			int target = -1;
			if (gcfg.worker_affinity == 2 && gcfg.worker_cpu_count > 0) {
				/* explicit list: worker i -> list[i % count] */
				int c = gcfg.worker_cpu[idx % gcfg.worker_cpu_count];
				if (c < CPU_SETSIZE && CPU_ISSET(c, &allowed))
					target = c;
				else
					slog(LOG_WARNING, "worker %d: CPU %d is not in the allowed set; not pinned\n", idx, c);
			} else {
				int want = idx % CPU_COUNT(&allowed);
				for (int c = 0; c < CPU_SETSIZE; c++) {
					if (!CPU_ISSET(c, &allowed) || want--) continue;
					target = c;
					break;
				}
			}
			if (target >= 0) {
				CPU_ZERO(&one); CPU_SET(target, &one);
				if (pthread_setaffinity_np(pthread_self(), sizeof(one), &one))
					slog(LOG_WARNING, "worker %d: cannot pin to CPU %d\n", idx, target);
			}
		}
	}
	pthread_mutex_lock(&reload_mutex);
	reload_active_workers++;
	pthread_mutex_unlock(&reload_mutex);
	atomic_fetch_add_explicit(&workers_ready, 1, memory_order_release);
	int gate;
	while (!(gate = atomic_load_explicit(&worker_start_gate, memory_order_acquire)))
		usleep(1000);
	if (gate < 0)
		goto unregister_worker;

	if(gcfg.async_tun)async_tun_select(idx);
	/* Enter worker loop */
	atomic_fetch_add_explicit(&g_workers_running, 1, memory_order_release);
	slog(LOG_DEBUG,"Starting worker thread %d\n",idx);

	struct pollfd pfd;
	memset(&pfd, 0, sizeof(pfd));
	pfd.fd = gcfg.tun_fd_addl[idx];
	pfd.events = POLLIN;

	struct timespec last_flush, mono_now;
	clock_gettime(CLOCK_MONOTONIC, &last_flush);
	unsigned direct_burst = 0;
	while (!atomic_load_explicit(&g_shutdown, memory_order_relaxed)) {
		worker_check_reload();
		if (atomic_load_explicit(&g_tun_tx_fatal, memory_order_relaxed)) {
			tun_io_fail("fatal TUN transmit failure", EIO); break;
		}
		if(gcfg.async_tun && async_tun_service()<0) {tun_io_fail("async completion failed",EIO);break;}
		if(gcfg.dispatch_mode) {
			uint8_t *frame;int length;int slot=dispatch_take(idx,&frame,&length);
			if(slot>=0) {tun_process_frame(frame,length,gcfg.tun_fd);dispatch_release(slot);}
			else {dispatch_wait(idx,gcfg.async_tun?1:100);stats_flush_idle();}
			stats_check_sync_request();
			clock_gettime(CLOCK_MONOTONIC,&mono_now);
			if(mono_now.tv_sec!=last_flush.tv_sec){stats_flush_worker();last_flush=mono_now;}
			continue;
		}
		int pret;
		if (direct_burst) {
			pfd.revents = POLLIN;
			pret = 1;
		} else {
			pret = poll(&pfd, 1, gcfg.async_tun ? 1 : 500);
		}
		stats_check_sync_request();
		if (pret > 0) {
			if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
				tun_io_fail("worker TUN poll reported a failed descriptor", EIO);
				break;
			}
			if (pfd.revents & POLLIN) {
				int reads;
				for (reads = 0; reads < WORKER_BURST_BUDGET; reads++) {
					int res = tun_read_packet(recv_buf, gcfg.tun_fd_addl[idx]);
					if (res == TUN_READ_CONSUMED) {
						continue;
					}
					if (res == TUN_READ_WOULDBLOCK) {
						break;
					}
					if (res == TUN_READ_INTR) {
						continue;
					}
					if (res == TUN_READ_FATAL)
						tun_io_fail("worker TUN read failed", errno);
					break;
				}
				direct_burst = tun_next_direct_burst(direct_burst,
											reads == WORKER_BURST_BUDGET);
			}
			clock_gettime(CLOCK_MONOTONIC, &mono_now);
			if (mono_now.tv_sec - last_flush.tv_sec >= 1 && g_tls_priv.batch_count > 0) {
				stats_flush_worker();
				last_flush = mono_now;
			}
		} else if (pret == 0) {
			clock_gettime(CLOCK_MONOTONIC, &mono_now);
			stats_flush_idle();
			last_flush = mono_now;
		} else {
			if (errno == EINTR)
				continue;
			tun_io_fail("worker TUN poll failed", errno);
			break;
		}
	}
	if(gcfg.async_tun && async_tun_finish()<0)tun_io_fail("async drain failed",EIO);
	stats_flush_worker();
	atomic_fetch_sub_explicit(&g_workers_running, 1, memory_order_release);
unregister_worker:
	stats_thread_exit();
	pthread_mutex_lock(&reload_mutex);
	reload_active_workers--;
	pthread_cond_broadcast(&reload_cond);
	pthread_mutex_unlock(&reload_mutex);
	return NULL;
}
#endif //__linux__

struct startup_opts {
	char *conffile;
	char *user;
	char *group;
	char *pidfile;
	const char *runtime_dir;
	const char *status_path;
	const char *metrics_path;
	int do_chroot;
	int detach;
	int do_mktun;
	int do_rmtun;
	int check_config;
	int check_offload;
	struct passwd *pw;
	struct group *gr;
};

static void parse_cli_args(int argc, char **argv, struct startup_opts *opts)
{
	int c, longind;
	static struct option longopts[] = {
		{ "mktun", 0, 0, 0 },
		{ "rmtun", 0, 0, 0 },
		{ "syslog", 0, 0, 0 },
		{ "stdout", 0, 0, 0 },
		{ "journal", 0, 0, 0 },
		{ "help", 0, 0, 'h' },
		{ "config", 1, 0, 'c' },
		{ "nodetach", 0, 0, 'n' },
		{ "user", 1, 0, 'u' },
		{ "group", 1, 0, 'g' },
		{ "chroot", 0, 0, 'r' },
		{ "pidfile", 1, 0, 'p' },
		{ "debug", 0, 0, 'd' },
		{ "tun-offload", 1, 0, 1001 },
		{ "check-offload", 0, 0, 1002 },
		{ "tun-steering", 1, 0, 1003 },
		{ "dispatch", 1, 0, 1004 },
		{ "packet-io", 1, 0, 1005 },
		{ "runtime-dir", 1, 0, 1006 },
		{ "status-file", 1, 0, 1007 },
		{ "check-config", 0, 0, 1008 },
		{ "metrics-file", 1, 0, 1009 },
		{ 0, 0, 0, 0 }
	};

	for (;;) {
		c = getopt_long(argc, argv, "c:dhnu:g:rp:", longopts, &longind);
		if (c == -1)
			break;
		switch (c) {
		case 1006: opts->runtime_dir = optarg; break;
		case 1007: opts->status_path = optarg; break;
		case 1009: opts->metrics_path = optarg; break;
		case 1004:
			if (!strcmp(optarg, "kernel")) gcfg.dispatch_mode = 0;
			else if (!strcmp(optarg, "flows")) gcfg.dispatch_mode = 1;
			else die("Invalid --dispatch: use kernel or flows");
#ifndef __linux__
			if (gcfg.dispatch_mode) die("Experimental dispatch requires Linux");
#endif
			break;
		case 1005:
			if (!strcmp(optarg, "sync")) gcfg.async_tun = 0;
			else if (!strcmp(optarg, "uring")) gcfg.async_tun = 1;
			else die("Invalid --packet-io: use sync or uring");
#ifndef TAYGA_WITH_URING
			if (gcfg.async_tun) die("io_uring requires build WITH_URING=1");
#endif
			break;
		case 1003:
#ifndef __linux__
			if (strcmp(optarg, "kernel")) die("Experimental steering requires Linux");
#endif
			if (!strcmp(optarg, "kernel")) {
				gcfg.tun_steering_flows = 0;
			} else if (!strcmp(optarg, "flows")) {
				gcfg.tun_steering_flows = 1;
			} else {
				die("Invalid --tun-steering: use kernel or flows");
			}
			break;
		case 1002:
			opts->check_offload = 1;
			break;
		case 1008:
			opts->check_config = 1;
			break;
		case 1001:
			if (strcasecmp(optarg, "off") == 0) {
				gcfg.tun_offload = TUN_OFFLOAD_OFF;
			} else if (strcasecmp(optarg, "tcp") == 0) {
				gcfg.tun_offload = TUN_OFFLOAD_TCP;
			} else if (strcasecmp(optarg, "auto") == 0) {
				gcfg.tun_offload = TUN_OFFLOAD_AUTO;
			} else if (strcasecmp(optarg, "udp") == 0) {
				gcfg.tun_offload = TUN_OFFLOAD_UDP;
			} else {
				die("Error: invalid value for --tun-offload (must be off, tcp, udp, or auto)");
			}
			break;
		case 0:
			switch (longind) {
			case 0: /* --mktun */
				if (opts->do_rmtun)
					die("Error: both --mktun and --rmtun specified");
				opts->do_mktun = 1;
				break;
			case 1: /* --rmtun */
				if (opts->do_mktun)
					die("Error: both --mktun and --rmtun specified");
				opts->do_rmtun = 1;
				break;
			case 2: /* --syslog */
				gcfg.log_out = LOG_TO_SYSLOG;
				break;
			case 3: /* --stdout */
				gcfg.log_out = LOG_TO_STDOUT;
				break;
			case 4: /* --journal */
				gcfg.log_out = LOG_TO_JOURNAL;
				break;
			default:
				usage(1);
			}
			break;
		case 'c':
			opts->conffile = optarg;
			break;
		case 'd':
			gcfg.debug_log = 1;
			gcfg.log_out = LOG_TO_STDOUT;
			opts->detach = 0;
			break;
		case 'n':
			opts->detach = 0;
			break;
		case 'u':
			opts->user = optarg;
			break;
		case 'g':
			opts->group = optarg;
			break;
		case 'r':
			opts->do_chroot = 1;
			break;
		case 'p':
			opts->pidfile = optarg;
			break;
		case 'h':
			usage(0);
			break;
		default:
			die("Try `%s --help' for more information (got %c)", argv[0], c);
		}
	}
}

static int setup_logging(const struct startup_opts *opts)
{
	/* Setup logging (force stdout for mktun/rmtun/check-config)
	 * before config parsing, which relies on slog(). */
	if (opts->do_mktun || opts->do_rmtun || opts->check_config) {
		gcfg.log_out = LOG_TO_STDOUT;
	} else if (gcfg.log_out == LOG_TO_SYSLOG) {
		openlog("tayga", LOG_PID | LOG_NDELAY, LOG_DAEMON);
	} else if (gcfg.log_out == LOG_TO_JOURNAL) {
		int r = journal_init("tayga");
		if (r < 0) {
			fprintf(stderr, "Error: Unable to initialize journal: %s\n", strerror(-r));
			return -1;
		}
	}
	return 0;
}

static void setup_runtime_paths(const struct startup_opts *opts)
{
	if (opts->runtime_dir) {
		if (opts->runtime_dir[0] != '/' || strlen(opts->runtime_dir) >= sizeof(gcfg.runtime_dir))
			die("runtime-dir must be an absolute path of at most 511 bytes");
		strcpy(gcfg.runtime_dir, opts->runtime_dir);
	}
#ifdef __linux__
	struct stat namespace_stat;
	if (!stat("/proc/self/ns/net", &namespace_stat))
		gcfg.runtime_netns = namespace_stat.st_ino;
#endif
	snprintf(gcfg.status_path, sizeof(gcfg.status_path), "%s/tayga-status.json", gcfg.runtime_dir);
	snprintf(gcfg.clat_info_path, sizeof(gcfg.clat_info_path), "%s/clat-info.json", gcfg.runtime_dir);
	if (opts->status_path) {
		if (opts->status_path[0] != '/' || strlen(opts->status_path) >= sizeof(gcfg.status_path))
			die("status-file must be an absolute path of at most 767 bytes");
		strcpy(gcfg.status_path, opts->status_path);
	}
	if (opts->metrics_path && *opts->metrics_path) {
		if (opts->metrics_path[0] != '/' || strlen(opts->metrics_path) >= sizeof(gcfg.metrics_path))
			die("metrics-file must be an absolute path of at most 767 bytes");
		if (same_destination_path(opts->metrics_path, gcfg.status_path))
			die("metrics-file must differ from status-file");
		strcpy(gcfg.metrics_path, opts->metrics_path);
	}
}

static int resolve_credentials(struct startup_opts *opts)
{
	if (opts->user) {
		opts->pw = getpwnam(opts->user);
		if (!opts->pw) {
			slog(LOG_CRIT, "Error: user %s does not exist\n", opts->user);
			return -1;
		}
	}
	if (opts->group) {
		opts->gr = getgrnam(opts->group);
		if (!opts->gr) {
			slog(LOG_CRIT, "Error: group %s does not exist\n", opts->group);
			return -1;
		}
	}
	return 0;
}

static int setup_data_dir(const struct startup_opts *opts)
{
	if (!gcfg.data_dir[0]) {
		if (opts->do_chroot) {
			slog(LOG_CRIT, "Error: cannot chroot when no data-dir "
					"is specified in %s\n", opts->conffile);
			return -1;
		}
		if (chdir("/")) {
			slog(LOG_CRIT, "Error: unable to chdir to /, aborting: %s\n",
					strerror(errno));
			return -1;
		}
	} else if (chdir(gcfg.data_dir) < 0) {
		if (opts->user || errno != ENOENT) {
			slog(LOG_CRIT, "Error: unable to chdir to %s, "
					"aborting: %s\n", gcfg.data_dir,
					strerror(errno));
			return -1;
		}
		if (mkdir(gcfg.data_dir, 0700) < 0) {
			slog(LOG_CRIT, "Error: unable to create %s, aborting: "
					"%s\n", gcfg.data_dir,
					strerror(errno));
			return -1;
		}
		if (chdir(gcfg.data_dir) < 0) {
			slog(LOG_CRIT, "Error: created %s but unable to chdir "
					"to it!?? (%s)\n", gcfg.data_dir,
					strerror(errno));
			return -1;
		}
	}
	if (opts->do_chroot && (!opts->pw || opts->pw->pw_uid == 0)) {
		slog(LOG_CRIT, "Error: chroot is ineffective without also "
				"specifying the -u option to switch to an "
				"unprivileged user\n");
		return -1;
	}
	return 0;
}

static void daemonize_and_write_pid(const struct startup_opts *opts)
{
	char pidbuf[32];

	if (opts->pidfile) {
		struct stat st;
		grt.pidfd = open(opts->pidfile, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (grt.pidfd < 0) {
			slog(LOG_CRIT, "Error, unable to open %s for "
					"writing: %s\n", opts->pidfile,
					strerror(errno));
			exit(1);
		}
		if (fstat(grt.pidfd, &st) < 0 || !S_ISREG(st.st_mode)) {
			slog(LOG_CRIT, "Error, %s is not a regular file\n", opts->pidfile);
			close(grt.pidfd);
			exit(1);
		}
	}
	if (opts->detach && daemon(1, 0) < 0) {
		slog(LOG_CRIT, "Error, unable to fork and detach: %s\n",
				strerror(errno));
		exit(1);
	}
	if (opts->pidfile) {
		snprintf(pidbuf, sizeof(pidbuf), "%ld\n", (long)getpid());
		if (write(grt.pidfd, pidbuf, strlen(pidbuf)) != (ssize_t)strlen(pidbuf)) {
			slog(LOG_CRIT, "Error, unable to write PID file.\n");
			exit(1);
		}
		close(grt.pidfd);
		grt.pidfd = -1;
	}
}

static void record_process_identity(void)
{
#ifdef __linux__
	FILE *identity = fopen("/proc/self/stat", "r");
	if (identity) {
		char line[4096];
		if (fgets(line, sizeof(line), identity)) {
			char *tail = strrchr(line, ')'), *save = NULL;
			if (tail) {
				char *token = strtok_r(tail + 1, " ", &save);
				for (int field = 3; token && field < 22; field++)
					token = strtok_r(NULL, " ", &save);
				if (token)
					snprintf(gcfg.process_start_ticks, sizeof(gcfg.process_start_ticks), "%s", token);
			}
		}
		fclose(identity);
	}
#endif
}

static void init_random_seed(void)
{
	if (!gcfg.cache_size && gcfg.flow_label_mode != FLOW_LABEL_COMPUTE)
		return;
	int urandom_fd = open("/dev/urandom", O_RDONLY);
	if (urandom_fd < 0) {
		slog(LOG_CRIT, "Unable to open /dev/urandom, aborting: %s\n", strerror(errno));
		exit(1);
	}
	int len = 8 * sizeof(uint32_t);
	int nread = read(urandom_fd, gcfg.rand, len);
	if (nread < 0) {
		slog(LOG_CRIT, "read /dev/urandom returned %s\n", strerror(errno));
		exit(1);
	}
	if (nread < len) {
		slog(LOG_CRIT, "read /dev/urandom returned EOF\n");
		exit(1);
	}
	close(urandom_fd);
	gcfg.rand[0] |= 1; /* need an odd number for IPv4 hash */
}

static void resolve_worker_count(void)
{
	if (gcfg.workers < 0) {
		int cpu_cores = sysconf(_SC_NPROCESSORS_ONLN);
		if (cpu_cores > MAX_WORKERS)
			cpu_cores = MAX_WORKERS;
		if (cpu_cores < 0) {
			slog(LOG_WARNING, "Unable to detect CPU cores, defaulting to 4\n");
			cpu_cores = 4;
		} else {
			slog(LOG_DEBUG, "Using %d workers based on CPU core count\n", cpu_cores);
		}
		gcfg.workers = cpu_cores;
	}
	if (gcfg.dispatch_mode && (gcfg.workers < 1 || gcfg.workers > 8 || gcfg.tun_steering_flows || gcfg.dynamic_pool || gcfg.map_file[0]))
		die("Experimental dispatch requires 1..8 workers, static inline mappings and kernel steering");
	if (gcfg.async_tun && gcfg.workers > 8)
		die("Experimental io_uring supports at most 8 workers");
}

static int path_has_dotdot(const char *p)
{
	while (*p) {
		while (*p == '/') p++;
		if (!*p) break;
		const char *end = strchr(p, '/');
		size_t len = end ? (size_t)(end - p) : strlen(p);
		if (len == 2 && p[0] == '.' && p[1] == '.')
			return 1;
		if (!end) break;
		p = end + 1;
	}
	return 0;
}

static void confine_chroot_path(char *path, size_t sz, const char *root, const char *what)
{
	if (!path || !path[0])
		return;
	size_t rlen = strlen(root);
	while (rlen > 1 && root[rlen - 1] == '/')
		rlen--;
	if (!path_has_dotdot(path) &&
	    ((rlen == 1 && root[0] == '/') ||
	     (!strncmp(path, root, rlen) && path[rlen] == '/'))) {
		const char *rel = (rlen == 1) ? path : path + rlen;
		if (strlen(rel) < sz) {
			memmove(path, rel, strlen(rel) + 1);
			return;
		}
	}
	slog(LOG_WARNING, "%s %s is outside chroot data-dir %s and is disabled under --chroot\n",
			what, path, root);
	path[0] = '\0';
}

static int drop_privileges(const struct startup_opts *opts)
{
	/* Confine and drop privileges BEFORE any thread exists: an error here
	 * can then abort cleanly, and no thread can retain extra credentials. */
	if (opts->do_chroot) {
		char root[PATH_MAX];
		if (!realpath(gcfg.data_dir, root))
			snprintf(root, sizeof(root), "%s", gcfg.data_dir);
		/* Never retain open directory FDs pointing outside the chroot. */
		telemetry_close_dirs();
		confine_chroot_path(gcfg.status_path, sizeof(gcfg.status_path), root, "status-file");
		confine_chroot_path(gcfg.metrics_path, sizeof(gcfg.metrics_path), root, "metrics-file");
		confine_chroot_path(gcfg.clat_info_path, sizeof(gcfg.clat_info_path), root, "clat-info");
		if (chroot(root) < 0) {
			slog(LOG_CRIT, "Unable to chroot to %s: %s\n",
					root, strerror(errno));
			return -1;
		}
		if (chdir("/")) {
			slog(LOG_CRIT, "Error: unable to chdir to /, aborting: %s\n",
					strerror(errno));
			return -1;
		}
	}
	if (opts->gr || opts->pw) {
		gid_t target_gid = opts->gr ? opts->gr->gr_gid : opts->pw->pw_gid;
		if (setgroups(1, &target_gid) < 0 ||
		    setresgid(target_gid, target_gid, target_gid) < 0) {
			slog(LOG_CRIT, "Error: cannot set gid to %d: %s\n",
					target_gid, strerror(errno));
			return -1;
		}
	}
	if (opts->pw) {
		uid_t target_uid = opts->pw->pw_uid;
		if (setresuid(target_uid, target_uid, target_uid) < 0) {
			slog(LOG_CRIT, "Error: cannot set uid to %d: %s\n",
					target_uid, strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int run_event_loop(uint8_t *recv_buf)
{
	struct pollfd pollfds[2];
	struct timespec last_main_flush, main_mono_now;
	int exit_code = 0;

	memset(pollfds, 0, sizeof(pollfds));
	pollfds[0].fd = signalfds[0];
	pollfds[0].events = POLLIN;
	pollfds[1].fd = gcfg.tun_fd;
	pollfds[1].events = POLLIN;

	clock_gettime(CLOCK_MONOTONIC, &last_main_flush);

	while (!atomic_load_explicit(&g_shutdown, memory_order_relaxed)) {
		int ret;
		if (atomic_load_explicit(&g_tun_tx_fatal, memory_order_relaxed)) {
			tun_io_fail("fatal TUN transmit failure", EIO);
			break;
		}
		if (gcfg.dispatch_mode)
			dispatch_expire();
		if (gcfg.async_tun && !gcfg.workers && async_tun_service() < 0) {
			tun_io_fail("main async completion failed", EIO);
			break;
		}
		ret = poll(pollfds, 2, gcfg.async_tun && !gcfg.workers ? 1 : 500);
		stats_check_sync_request();
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			slog(LOG_ERR, "poll returned error %s\n", strerror(errno));
			atomic_store_explicit(&g_shutdown, true, memory_order_relaxed);
			exit_code = 1;
			break;
		}
		if (ret > 0) {
			if (pollfds[0].revents)
				signal_read();
			if (atomic_load_explicit(&g_shutdown, memory_order_relaxed))
				break;
			if (pollfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
				tun_io_fail("main TUN poll reported a failed descriptor", EIO);
				exit_code = 1;
				break;
			}
			if (pollfds[1].revents & POLLIN) {
				for (int reads = 0; reads < WORKER_BURST_BUDGET; reads++) {
					int res = tun_read_packet(recv_buf, gcfg.tun_fd);
					if (res == TUN_READ_CONSUMED || res == TUN_READ_INTR)
						continue;
					if (res == TUN_READ_WOULDBLOCK)
						break;
					if (res == TUN_READ_FATAL) {
						tun_io_fail("main TUN read failed", errno);
						exit_code = 1;
					}
					break;
				}
			}
			clock_gettime(CLOCK_MONOTONIC, &main_mono_now);
			if (main_mono_now.tv_sec - last_main_flush.tv_sec >= 1 && g_tls_priv.batch_count > 0) {
				stats_flush_worker();
				last_main_flush = main_mono_now;
			}
		} else {
			clock_gettime(CLOCK_MONOTONIC, &main_mono_now);
			stats_flush_idle();
			last_main_flush = main_mono_now;
		}
		atomic_store_explicit(&now, tayga_mono_sec(), memory_order_relaxed);
		if (gcfg.cache_size && (gcfg.last_cache_maint +
						CACHE_CHECK_INTERVAL < now ||
					gcfg.last_cache_maint > now)) {
			addrmap_maint();
			gcfg.last_cache_maint = now;
		}
		if (gcfg.dynamic_pool && (gcfg.last_dynamic_maint +
						POOL_CHECK_INTERVAL < now ||
					gcfg.last_dynamic_maint > now)) {
			dynamic_maint(gcfg.dynamic_pool, 0);
			gcfg.last_dynamic_maint = now;
		}
	}
	return exit_code;
}

int main(int argc, char **argv)
{
	int ret;
	struct startup_opts opts = {
		.conffile = TAYGA_CONF_PATH,
		.runtime_dir = getenv("TAYGA_RUNTIME_DIR"),
		.status_path = getenv("TAYGA_STATUS_FILE"),
		.metrics_path = getenv("TAYGA_METRICS_FILE"),
		.detach = 1,
	};
	progname = argv[0];

	if (config_init() < 0) return 1;
	stats_init();
	atomic_store_explicit(&now, tayga_mono_sec(), memory_order_relaxed);
	if (pthread_mutex_init(&gcfg.cache_mutex, NULL) ||
	    pthread_mutex_init(&gcfg.map_mutex, NULL))
		die("Failed to initialize mapping mutexes");

	parse_cli_args(argc, argv, &opts);
	grt.conffile = opts.conffile;

	if (opts.check_config && (opts.do_mktun || opts.do_rmtun || opts.check_offload))
		die("Error: --check-config cannot be combined with tunnel operations");
	if (opts.check_offload)
		return tun_check_offload_support();

	if (setup_logging(&opts) < 0)
		return 1;
	if (config_read(opts.conffile) < 0)
		return 1;
	setup_runtime_paths(&opts);
	if (config_validate() < 0)
		return 1;
	if (opts.check_config) {
		const char *path = gcfg.map_file;
		char joined[PATH_MAX];
		/* Match setup_data_dir without creating or changing directories. */
		if (*path && *path != '/') {
			const char *dir = gcfg.data_dir[0] ? gcfg.data_dir : "/";
			int n = snprintf(joined, sizeof(joined), "%s/%s", dir, path);
			if (n < 0 || (size_t)n >= sizeof(joined))
				die("map-file path too long");
			path = joined;
		}
		return addrmap_load_file(&gcfg, path) != ERROR_NONE;
	}

	if (opts.do_mktun || opts.do_rmtun) {
		if (opts.user)
			die("Error: cannot specify -u or --user with mktun/rmtun operation");
		if (opts.group)
			die("Error: cannot specify -g or --group with mktun/rmtun operation\n");
		if (opts.do_chroot)
			die("Error: cannot specify -r or --chroot with mktun/rmtun operation\n");
		return tun_setup(opts.do_mktun, opts.do_rmtun) ? 1 : 0;
	}

	if (resolve_credentials(&opts) < 0 || setup_data_dir(&opts) < 0)
		return 1;

	/* If using a map-file, read it after doing chroot/chdir */
	if (gcfg.map_file[0] && addrmap_reload() != ERROR_NONE) {
		slog(LOG_CRIT, "Error: map-file %s is configured but not readable\n",
			gcfg.map_file);
		return 1;
	}

	daemonize_and_write_pid(&opts);
	record_process_identity();
	slog(LOG_INFO, "Starting tayga " TAYGA_VERSION "\n");
	slog(LOG_DEBUG, "Compiled from " TAYGA_BRANCH "\n");
	slog(LOG_DEBUG, "Commit " TAYGA_COMMIT "\n");

	init_random_seed();
	resolve_worker_count();

	if (gcfg.cache_size && create_cache())
		return 1;

	uint8_t *recv_buf = (uint8_t *)malloc(RECV_BUF_SIZE);
	if (!recv_buf) {
		slog(LOG_CRIT, "Error: unable to allocate %d bytes for receive buffer\n", RECV_BUF_SIZE);
		return 1;
	}

#ifdef __linux__
	for (int i = 0; i < gcfg.workers; i++) {
		worker_buffers[i] = malloc(RECV_BUF_SIZE);
		if (!worker_buffers[i]) {
			for (int j = 0; j < i; j++) free(worker_buffers[j]);
			free(recv_buf);
			return 1;
		}
	}
#endif
	signal_setup();
	if (tun_setup(0, 0)) goto startup_failed;
	if (gcfg.dispatch_mode && dispatch_init(gcfg.workers)) goto startup_failed;
	if (gcfg.async_tun && async_tun_init()) goto startup_failed;
	if (gcfg.async_tun && !gcfg.workers) async_tun_select(0);
	slog(LOG_INFO, "Packet I/O: dispatch=%s transmit=%s\n",
	     gcfg.dispatch_mode ? "flows" : "kernel", gcfg.async_tun ? "uring" : "sync");

	ret = notify_prepare();
	if (ret < 0)
		slog(LOG_WARNING, "Readiness socket unavailable (%s); continuing without notification\n",
				strerror(-ret));

	if (drop_privileges(&opts) < 0)
		goto startup_failed;

	if (gcfg.data_dir[0] && gcfg.dynamic_pool)
		load_dynamic(gcfg.dynamic_pool);

#ifdef __linux__
	for (int i = 0; i < gcfg.workers; i++) {
		grt.thread_ids[i] = i;
		ret = pthread_create(&gcfg.threads[i], NULL, worker, &grt.thread_ids[i]);
		if (ret) { errno = ret; goto startup_failed; }
		grt.created_workers++;
	}
	while (atomic_load_explicit(&workers_ready, memory_order_acquire) != grt.created_workers)
		usleep(1000);
#endif

	print_op_info();
	tun_setup_commit();
	stats_main_start();
#ifdef __linux__
	atomic_store_explicit(&worker_start_gate, 1, memory_order_release);
#endif
	telemetry_start(gcfg.status_path, 5);
	ret = notify("READY=1");
	if (ret < 0)
		slog(LOG_WARNING, "Readiness notification failed: %s\n", strerror(-ret));

	int exit_code = run_event_loop(recv_buf);

	/* Graceful shutdown */
	stats_main_stop();
	if (gcfg.dispatch_mode) dispatch_stop();
#ifdef __linux__
	for (int i = 0; i < gcfg.workers; i++)
		pthread_join(gcfg.threads[i], NULL);
#endif
	/* No more packet processing can create or refresh a lease. */
	if (gcfg.dynamic_pool)
		dynamic_maint(gcfg.dynamic_pool, 1);
	if (atomic_load_explicit(&g_tun_io_failure, memory_order_relaxed) || atomic_load(&g_tun_tx_fatal))
		exit_code = 1;
	if (gcfg.async_tun && !gcfg.workers && async_tun_finish() < 0) exit_code = 1;
	if (gcfg.dispatch_mode) dispatch_destroy();
	if (gcfg.async_tun) async_tun_destroy();
	stats_flush_worker();
	stats_dump();
	if (gcfg.tun_offload_effective != TUN_OFFLOAD_OFF)
		gso_dump_stats();
	telemetry_stop();
	free(recv_buf);
#ifdef __linux__
	for (int i = 0; i < gcfg.workers; i++) free(worker_buffers[i]);
#endif
	return exit_code;

startup_failed:
	slog(LOG_CRIT, "Startup failed: %s\n", strerror(errno));
#ifdef __linux__
	atomic_store_explicit(&worker_start_gate, -1, memory_order_release);
	for (int i = 0; i < grt.created_workers; i++) pthread_join(gcfg.threads[i], NULL);
	for (int i = 0; i < gcfg.workers; i++) free(worker_buffers[i]);
#endif
	if (gcfg.async_tun) async_tun_destroy();
	if (gcfg.dispatch_mode) dispatch_destroy();
	tun_setup_abort();
	free(recv_buf);
	return 1;
}
