/*
 *  tayga.h -- main header file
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
#ifndef __TAYGA_H__
#define __TAYGA_H__

#include <stdio.h>
#include <assert.h>
#include <stdalign.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <poll.h>
#include <fcntl.h>
#include <syslog.h>
#include <errno.h>
#include <time.h>
#include <stdarg.h>
#include <pthread.h>
#include "version.h"
#include "stats.h"
#include <net/if.h>
#if defined(__linux__)
#include <linux/if_tun.h>
#include <linux/if_ether.h>
#elif defined(__FreeBSD__)
#include <net/if_tun.h>
#include <netinet/if_ether.h>
#include <net/ethernet.h>
#include <sys/uio.h>
#else
#error "Could not find headers for platform"
#endif
#include "list.h"
#include "gso.h"

#ifndef IPPROTO_DCCP
#define IPPROTO_DCCP 33
#endif
#ifndef IPPROTO_UDPLITE
#define IPPROTO_UDPLITE 136
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP 132
#endif

#ifdef COVERAGE_TESTING
//for coverage testing
inline static void dummy()
{
	static volatile int temp;
	temp++;
	(void)temp;
}
#else
#define dummy()
#endif

#ifndef likely
#define likely(x)   __builtin_expect(!!(x), 1)
#endif
#ifndef unlikely
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif


#ifdef __linux__
/*
 * Linux TUN can prepend a four-byte packet-information header (tun_pi) to
 * every packet.  TAYGA only attaches to L3 TUN devices, so the IP version
 * already identifies the protocol.  IFF_NO_PI removes this per-packet
 * metadata from both directions.  The output packet structs keep tun_pi as
 * their first member so the BSD layout remains unchanged; tun_writev() skips
 * it on Linux.
 */
#define	TUN_SET_PROTO(_pi, _af)			do { (void)(_pi); (void)(_af); } while (0)
#endif

#ifdef __FreeBSD__
#define s6_addr8  __u6_addr.__u6_addr8
#define s6_addr16 __u6_addr.__u6_addr16
#define s6_addr32 __u6_addr.__u6_addr32

struct tun_pi {
	int	proto;
};

#define ETH_P_IP AF_INET
#define	ETH_P_IPV6 AF_INET6
#define	TUN_SET_PROTO(_pi, _af)			{ (_pi)->proto = htonl(_af); }
#define	TUN_GET_PROTO(_pi)			ntohl((_pi)->proto)
#endif

/* Configuration knobs */

/* Number of seconds of silence before a map ages out of the cache */
#define CACHE_MAX_AGE		120

/* Number of seconds between cache ageing passes */
#define CACHE_CHECK_INTERVAL	5

/* Number of seconds between dynamic pool ageing passes */
#define POOL_CHECK_INTERVAL	45

/* Valid token delimiters in config file and dynamic map file */
#define DELIM		" \t\r\n"

/// Default configuration path
#ifndef TAYGA_CONF_PATH
#define TAYGA_CONF_PATH "/etc/tayga.conf"
#endif

/* Maximum number of threads (sizes thread pool array) */
#ifdef __linux__
#define MAX_WORKERS 64
#endif
#ifdef __FreeBSD__
#define MAX_WORKERS 0
#endif

/* Headroom reserved before packet payload for in-place header translation */
#define HEADROOM 64

/* Size of receive buffer(s) */
/* IPv6's largest non-jumbo packet is 40 + 65535 bytes. Reserve the maximum
 * vnet header too; the extra byte lets tun_read_packet detect a full buffer. */
#define RECV_BUF_SIZE (HEADROOM + 40 + 65535 + 12 + 1)
/* Protocol structures */

struct ip4 {
	uint8_t ver_ihl; /* 7-4: ver==4, 3-0: IHL */
	uint8_t tos;
	uint16_t length;
	uint16_t ident;
	uint16_t flags_offset; /* 15-13: flags, 12-0: frag offset */
	uint8_t ttl;
	uint8_t proto;
	uint16_t cksum;
	struct in_addr src;
	struct in_addr dest;
};

static_assert(alignof(struct ip4) <= 4,"Struct IP4 must be 4-byte aligned");
static_assert(sizeof(struct ip4) == 20,"Struct IP4 must be 20 bytes long");

static inline uint16_t ip4_header_checksum(const struct ip4 *ip4)
{
	uint32_t w[5];
	memcpy(w, ip4, sizeof(w));
	uint64_t sum = (uint64_t)w[0] + w[1] + w[2] + w[3] + w[4];
	sum = (sum & 0xffffffff) + (sum >> 32);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

#define IP4_F_DF	0x4000
#define IP4_F_MF	0x2000
#define IP4_F_MASK	0x1fff

struct ip6 {
	uint32_t ver_tc_fl; /* 31-28: ver==6, 27-20: traf cl, 19-0: flow lbl */
	uint16_t payload_length;
	uint8_t next_header;
	uint8_t hop_limit;
	struct in6_addr src;
	struct in6_addr dest;
};

static_assert(alignof(struct ip6) <= 4,"Struct IP6 must be 4-byte aligned");
static_assert(sizeof(struct ip6) == 40,"Struct IP6 must be 40 bytes long");

struct ip6_frag {
	uint8_t next_header;
	uint8_t reserved;
	uint16_t offset_flags; /* 15-3: frag offset, 2-0: flags */
	uint32_t ident;
};

static_assert(alignof(struct ip6_frag) <= 4,"Struct ip6_frag must be 4-byte aligned");
static_assert(sizeof(struct ip6_frag) == 8,"Struct ip6_frag must be 8 bytes long");

#define IP6_F_MF	0x0001
#define IP6_F_MASK	0xfff8

struct icmp {
	uint8_t type;
	uint8_t code;
	uint16_t cksum;
	uint32_t word;
};

static_assert(alignof(struct icmp) <= 4,"Struct ICMP must be 4-byte aligned");
static_assert(sizeof(struct icmp) == 8,"Struct ICMP must be 8 bytes long");

#define	WKPF	(htonl(0x0064ff9b))

/* Adjusting the MTU by 20 does not leave room for the IP6 fragmentation
   header, for fragments with the DF bit set.  Follow up with BEHAVE on this.

   (See http://www.ietf.org/mail-archive/web/behave/current/msg08499.html)
 */
#define MTU_ADJ		20u

/* Minimum MTU allowed by IPv6 */
#define MTU_MIN 1280

/* Maximum config arguments in parser */
#define MAX_ARGS 10


/* TAYGA data definitions */

/// Packet structure
struct pkt {
	/* Keep replies on the same TUN queue that delivered this packet. */
	int tun_fd;
	struct ip4 *ip4;
	struct ip6 *ip6;
	struct ip6_frag *ip6_frag;
	struct icmp *icmp;
	uint8_t data_proto;
	uint8_t *data;
	uint32_t data_len;
	uint32_t header_len; /* inc IP hdr for v4 but excl IP hdr for v6 */
	uint32_t gso_sent_payload; /* software GSO: payload bytes already emitted before a failure */
	uint32_t gso_unsent_segments; /* software GSO: segments not emitted because of that failure */
	uint32_t next_hdr_offset; /* v6: offset of the Next Header field naming data_proto */
	struct virtio_net_hdr_raw vhdr;
	int has_vhdr;
};

// Ensure that the data field has enough alignment for ip4 and ip6 structs
static_assert((offsetof(struct pkt, data) & (alignof(struct ip4) - 1)) == 0,"Packet data must be aligned for IP4");
static_assert((offsetof(struct pkt, data) & (alignof(struct ip6) - 1)) == 0,"Packet data must be aligned for IP6");
static_assert((HEADROOM & (alignof(struct ip4) - 1)) == 0, "HEADROOM must be aligned for IP4");
static_assert((HEADROOM & (alignof(struct ip6) - 1)) == 0, "HEADROOM must be aligned for IP6");

/// Type of mapping in mapping list
enum {
	MAP_TYPE_STATIC,			//Static map
	MAP_TYPE_RFC6052,			//Map generated from RFC6052 prefix
	MAP_TYPE_DYNAMIC_POOL,		//Dynamic map pool without specific host mapping
	MAP_TYPE_DYNAMIC_HOST,		//Dynamic map host
	MAP_TYPE_MAX
};

/// String verson of mapping list above
#define MAP_TYPE_LIST {"STATIC","RFC6052","DYNAMIC_POOL","DYNAMIC_HOST","UNKNOWN"}

/// Mapping entry (IPv4)
struct map4 {
	struct in_addr addr;
	struct in_addr mask;
	int prefix_len;
	int type;
	struct list_head list; /* gcfg.map4_list */
};

/// Mapping entry (IPv6)
struct map6 {
	struct in6_addr addr;
	struct in6_addr mask;
	int prefix_len;
	int type;
	struct list_head list; /* gcfg.map6_list */
};

/// Origin of static mapping entry
enum {
	MAP_ORIGIN_SELF,			//Map is Tayga's own address
	MAP_ORIGIN_CONFFILE,		//Map originated from tayga.conf
	MAP_ORIGIN_MAPFILE,			//Map originated from map-file
	MAP_ORIGIN_MAX
};

/// String verson of origin above
#define MAP_ORIGIN_LIST {"SELF","CONF-FILE","MAP-FILE","UNKNOWN"}

/// Mapping entry (Static Maps)
struct map_static {
	struct map4 map4;
	struct map6 map6;
	int line_no;
	int origin;
};

/// Free addresses
struct free_addr {
	uint32_t addr; /* in-use address (host order) */
	uint32_t count; /* num of free addresses after addr */
	struct list_head list; /* list of struct free_addr */
};

/// Mapping entry (Dynamic Map)
struct map_dynamic {
	struct map4 map4;
	struct map6 map6;
	struct cache_entry *cache_entry;
	time_t last_use;
	struct list_head list; /* referenced by struct dynamic_pool */
	struct free_addr free;
};

static_assert(sizeof(time_t) == 8, "64-bit time_t is required");

/// Mapping entry (Dynamic Pool)
struct dynamic_pool {
	struct map4 map4;
	struct list_head mapped_list;  /* list of struct map_dynamic */
	struct list_head dormant_list; /* list of struct map_dynamic */
	struct list_head free_list;    /* list of struct free_addr */
	struct free_addr free_head;
	uint32_t free_count;
	int scan_exhausted;
	time_t last_exhaust_log;
};

/// IP Cache entry
struct cache_entry {
	struct in6_addr addr6;
	struct in_addr addr4;
	time_t last_use;
	uint32_t flags;
	uint16_t ip4_ident;
	struct list_head list;  /* gcfg.cache_active or gcfg.cache_pool */
	struct list_head hash4; /* gcfg.hash_table4 */
	struct list_head hash6; /* gcfg.hash_table6 */
};

/// IP Address or Route Entry (IPv4)
struct tun_ip4 {
	struct in_addr addr;
	int prefix_len;
	struct list_head list; /* gcfg.tun_ip4_list and gcfg.tun_rt4_list */
};

/// IP Address or Route Entry (IPv6)
struct tun_ip6 {
	struct in6_addr addr;
	int prefix_len;
	struct list_head list; /* gcfg.tun_ip6_list and gcfg.tun_rt6_list */
};

/// Cache flag bits
enum {
	CACHE_F_SEEN_4TO6	= (1<<0),
	CACHE_F_SEEN_6TO4	= (1<<1),
	CACHE_F_GEN_IDENT	= (1<<2),
	CACHE_F_REP_AGEOUT	= (1<<3),
	CACHE_F_RFC6052		= (1<<4),
};

#define WORKER_CPU_MAX 64

/// UDP Checksum options
enum flow_label_mode {
	FLOW_LABEL_ZERO,	/* RFC 7915 default */
	FLOW_LABEL_COMPUTE	/* RFC 6437 hash of the IPv4 flow */
};

enum udp_cksum_mode {
	UDP_CKSUM_DROP,
	UDP_CKSUM_CALC,
	UDP_CKSUM_FWD
};

/// Configuration structure
struct config {
	// Tunnel parameters
	char tundev[IFNAMSIZ];
	int tun_fd;
	uint16_t mtu;
	int tun_up;
	struct list_head tun_ip4_list;
	struct list_head tun_ip6_list;
	struct list_head tun_rt4_list;
	struct list_head tun_rt6_list;

	//Map paramters
	struct in_addr local_addr4;
	struct in6_addr local_addr6;
	struct in_addr icmp_v4_pool_addr;
	struct in_addr icmp_v4_pool_mask;
	int icmp_v4_pool_len; /* RFC 6791: 0 = disabled (use local_addr4) */
	struct list_head map4_list;
	struct list_head map6_list;
	/* Set after validation when no code path can modify static maps. */
	int maps_immutable;
	char runtime_dir[512];
	int runtime_dir_configured;
	unsigned long long runtime_netns;
	char process_start_ticks[32];
	char status_path[768];
	char metrics_path[768]; /* empty: Prometheus file disabled */
	char clat_info_path[768];

	//Dynamic map parameters
	char data_dir[512];
	int dyn_min_lease;
	int dyn_max_lease;
	int max_commit_delay;
	struct dynamic_pool *dynamic_pool;

	//Reloadable map file parameters
	char map_file[512];

	//Cache
	int hash_bits;
	int cache_size;
	uint32_t rand[8];
	struct list_head cache_pool;
	struct list_head cache_active;
	time_t last_cache_maint;
	struct list_head *hash_table4;
	struct list_head *hash_table6;
	time_t last_dynamic_maint;
	time_t last_map_write;
	int map_write_pending;

	//Other config parameters
	uint32_t ipv6_offlink_mtu;
	int wkpf_strict;
	uint32_t icmp_rate_limit;	/* originated ICMP errors/s; 0 = default (1000), UINT32_MAX = unlimited */
	int log_opts;
	int debug_log;
	enum flow_label_mode flow_label_mode;
	enum udp_cksum_mode udp_cksum_mode;	
	enum {
		LOG_TO_SYSLOG = 0,
		LOG_TO_STDOUT = 1,
		LOG_TO_JOURNAL = 2,
	} log_out;

	//Multiqueue related
	int workers;
	int worker_affinity;	/* 0 off, 1 worker i -> i-th allowed CPU, 2 explicit list (Linux) */
	int worker_cpu_count;
	int worker_cpu[WORKER_CPU_MAX];	/* worker i -> worker_cpu[i % count] when worker_affinity == 2 */
	pthread_mutex_t cache_mutex;
	pthread_mutex_t map_mutex;
	pthread_t threads[MAX_WORKERS];
	int tun_fd_addl[MAX_WORKERS];
	int dispatch_mode; /* bounded experimental software ingress dispatch */
	int async_tun; /* explicit io_uring TX prototype */
	int tun_steering_flows;  /* opt-in 4-tuple flow steering */
	int tun_steering_effective;
	int tun_steering_errno;

	//Offload parameters
	enum tun_offload_mode tun_offload; /* requested policy */
	enum tun_offload_mode tun_offload_effective;
	unsigned int tun_offload_flags;
	int tun_offload_complete;
	int tun_offload_errno;
	int tun_offload_queue;
	const char *tun_offload_reason;
	int vnet_hdr_sz;
	int tun_has_uso;
};

/// Process/daemon runtime state separated from declarative configuration
struct tayga_runtime {
	const char *conffile;
	int pidfd;
	int created_workers;
	int thread_ids[MAX_WORKERS];
};

/// Logging flags
enum {
	LOG_OPT_REJECT = (1<<0),	//Packet was rejected
	LOG_OPT_DROP   = (1<<1),	//Packet was dropped
	LOG_OPT_ICMP   = (1<<2),	//Packet kicked back an ICMP for any reason
	LOG_OPT_SELF   = (1<<3),	//Packet was destined to ourselves
	LOG_OPT_DYN    = (1<<4),	//Events involving dynamic pool
	LOG_OPT_CONFIG = (1<<15),	//Log has been configured (used in conf file validation)
};

/// Packet error codes
enum {
	ERROR_NONE = 0,
	ERROR_REJECT = -1,
	ERROR_DROP = -2,
	ERROR_LOCAL = -3,
};


/* Macros and static functions */

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#  define BIG_LITTLE(x, y) (x)
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#  define BIG_LITTLE(x, y) (y)
#else
# error Unsupported byte order
#endif

/* Get a pointer to the object containing x, which is of type "type" and
 * embeds x as a field called "field" */
#define container_of(x, type, field) ({ \
		const typeof( ((type *)0)->field ) *__mptr = (x); \
		(type *)( (char *)__mptr - offsetof(type, field) );})

#define IN6_IS_IN_NET(addr,net,mask) \
		((net)->s6_addr32[0] == ((addr)->s6_addr32[0] & \
						(mask)->s6_addr32[0]) && \
		 (net)->s6_addr32[1] == ((addr)->s6_addr32[1] & \
			 			(mask)->s6_addr32[1]) && \
		 (net)->s6_addr32[2] == ((addr)->s6_addr32[2] & \
			 			(mask)->s6_addr32[2]) && \
		 (net)->s6_addr32[3] == ((addr)->s6_addr32[3] & \
			 			(mask)->s6_addr32[3]))


/* TAYGA function prototypes */
extern struct config gcfg;
extern struct tayga_runtime grt;
extern _Atomic time_t now;
void addrmap_invalidate_front(void);
int addrmap_build_index(void);
uint32_t flow_label_4to6(const uint8_t *ip4, uint32_t len);
void addrmap_free_index(void);

/* Runtime tick for lease/cache ageing: monotonic, so NTP/RTC jumps cannot
 * expire live leases.  Wall-clock time is only used at the dynamic.map file
 * boundary (see load_dynamic()/write_to_file()). */
static inline time_t tayga_mono_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (time_t)ts.tv_sec;
}

/* addrmap.c */
int validate_ip4_addr(const struct in_addr *a);
int validate_ip6_addr(const struct in6_addr *a);
int is_private_ip4_addr(const struct in_addr *a);
int calc_ip4_mask(struct in_addr *mask, const struct in_addr *addr, int len);
int calc_ip6_mask(struct in6_addr *mask, const struct in6_addr *addr, int len);
int create_cache(void);
int insert_map4(struct map4 *m, struct map4 **conflict);
int insert_map6(struct map6 *m, struct map6 **conflict);
int insert_map4_to(struct list_head *head, struct map4 *m, struct map4 **conflict);
int insert_map6_to(struct list_head *head, struct map6 *m, struct map6 **conflict);
struct map4 *find_map4(const struct in_addr *addr4);
struct map6 *find_map6(const struct in6_addr *addr6);
int append_to_prefix(struct in6_addr *addr6, const struct in_addr *addr4,
		const struct in6_addr *prefix, int prefix_len);
int map_ip4_to_ip6(struct in6_addr *addr6, const struct in_addr *addr4);
int map_ip6_to_ip4(struct in_addr *addr4, const struct in6_addr *addr6, int dyn_alloc);
int map_ip6_to_ip4_hairpin(struct in_addr *addr4, const struct in6_addr *addr6);
void addrmap_maint(void);
void addrmap_flush_cache_locked(void);
int addrmap_file_conflicts_pool(struct config *target, struct dynamic_pool *pool);
int addrmap_load_file(struct config *target, const char *path);
int addrmap_reload(void);

/* conffile.c */
int config_init(void);
void config_free(void);
int config_read(char *conffile);
int config_validate(void);
int config_reload(const char *conffile);

/* dynamic.c */
struct map6 *assign_dynamic(const struct in6_addr *addr6);
void load_dynamic(struct dynamic_pool *pool);
void dynamic_maint(struct dynamic_pool *pool, int shutdown);
void dynamic_get_stats(uint32_t *mapped, uint32_t *dormant, uint32_t *free_addrs);
void dynamic_evict_lease(struct dynamic_pool *pool, struct map_dynamic *d);
void dynamic_free_pool(struct dynamic_pool *pool);

/* nat64.c */
void handle_ip4(struct pkt *p);
void handle_ip6(struct pkt *p);
int xlate_payload_4to6(struct pkt *p, struct ip6 *ip6, int em);
int xlate_payload_6to4(struct pkt *p, struct ip4 *ip4, int em);
void log_pkt4(int err, struct pkt *p, const char *msg);
void log_pkt6(int err, struct pkt *p, const char *msg);
void host_send_icmp4_error(uint8_t type, uint8_t code, uint32_t word, struct pkt *orig);
void host_send_icmp6_error(uint8_t type, uint8_t code, uint32_t word, struct pkt *orig);
void icmp_rate_limit_reset(void);
uint16_t next_ip4_ident(void);
/* Reserve count consecutive host-order IDs for one immediately emitted aggregate. */
uint16_t reserve_ip4_ident(uint16_t count);
void set_ip4_ident_counter(uint16_t val);
uint16_t ip_checksum(void *d, uint32_t c);
uint16_t ones_add(uint16_t a, uint16_t b);
uint16_t ip4_checksum(struct ip4 *ip4, uint32_t data_len, uint8_t proto);
uint16_t ip6_checksum(struct ip6 *ip6, uint32_t data_len, uint8_t proto);

/* log.c */
#define STRINGIFY_IMPL(x) #x
#define STRINGIFY(x) STRINGIFY_IMPL(x)
#define slog(prio, ...) slog_impl(prio, "CODE_FILE=" __FILE__, "CODE_LINE=" STRINGIFY(__LINE__), __func__, __VA_ARGS__)
void slog_impl(int priority, const char *file, const char *line, const char *func, const char *format, ...)
	__attribute__((format(printf, 5, 6)));
int notify(const char *msg);
int notify_prepare(void);
int journal_init(const char *progname);
void journal_cleanup(void);
int journal_printv_with_location(
        int priority, const char *file, const char *line, const char *func,
        const char *format, va_list ap)
        __attribute__((format(printf, 5, 0)));

#define TUN_READ_CONSUMED    0
#define TUN_READ_WOULDBLOCK  1
#define TUN_READ_INTR        2
#define TUN_READ_FATAL      -1

#define WORKER_BURST_BUDGET 32
/* A full nonblocking burst already establishes that more input may be ready.
 * Retain a periodic poll to observe descriptor failure flags, while checking
 * shutdown and statistics synchronization after every ordinary burst. */
#define WORKER_DIRECT_BURSTS 8
static inline unsigned tun_next_direct_burst(unsigned previous, int exhausted)
{
	return exhausted && previous + 1 < WORKER_DIRECT_BURSTS ? previous + 1 : 0;
}

/* tun.c */
int tun_setup(int do_mktun, int do_rmtun);
void tun_setup_commit(void);
void tun_setup_abort(void);
int tun_check_offload_support(void);
int set_nonblock(int fd);
int tun_read_packet(uint8_t * recv_buf, int tun_fd);
int tun_process_frame(uint8_t *recv_buf, int ret, int tun_fd);
void tun_read(uint8_t * recv_buf, int tun_fd);
ssize_t tun_write(int tun_fd, const void *buf, size_t len);
ssize_t tun_write_vnet(int tun_fd, const struct virtio_net_hdr_raw *vhdr, const void *buf, size_t len);
ssize_t tun_write_vnet_inplace(int tun_fd, const struct virtio_net_hdr_raw *vhdr, void *buf, size_t len);
ssize_t tun_writev(int tun_fd, const struct iovec *iov, int iovcnt);
ssize_t tun_writev_vnet(int tun_fd, const struct virtio_net_hdr_raw *vhdr, const struct iovec *iov, int iovcnt);


/* stats_exporter.c */
void telemetry_prepare_dir(const char *status_path); /* call before chroot() */
void telemetry_close_dirs(void);
void telemetry_start(const char *status_path, int interval_sec);
void telemetry_stop(void);
void telemetry_trigger(void);
void telemetry_write_status(const char *state);

#endif /* #ifndef __TAYGA_H__ */
