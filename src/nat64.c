/*
 *  nat64.c -- IPv4/IPv6 header rewriting routines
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

#include <stdatomic.h>
#include <stdbool.h>
#include "icmp_rate_limit.h"
#include "tayga.h"

/* Segments an aborted software-GSO aggregate did not deliver: exact after a
 * mid-stream write failure, an MSS-based estimate for an aggregate rejected
 * before any segment was built. */
static uint32_t gso_unsent_estimate(const struct pkt *p)
{
	if (p->gso_unsent_segments)
		return p->gso_unsent_segments;
	if (p->vhdr.gso_size)
		return (p->data_len + p->vhdr.gso_size - 1) / p->vhdr.gso_size;
	return 1;
}

static inline uint16_t get_u16(const void *ptr)
{
	uint16_t val;
	memcpy(&val, ptr, sizeof(val));
	return val;
}

static inline void put_u16(void *ptr, uint16_t val)
{
	memcpy(ptr, &val, sizeof(val));
}

/* Protocol headers */
struct ip6_data {
    struct tun_pi pi;
    struct ip6 ip6;
    struct ip6_frag ip6_frag;
};

struct ip6_icmp {
    struct tun_pi pi;
    struct ip6 ip6;
    struct icmp icmp;
};

struct ip6_error {
    struct tun_pi pi;
    struct ip6 ip6;
    struct icmp icmp;
    struct ip6 ip6_em;
    struct ip6_frag ip6_em_frag;
};

struct ip4_data {
    struct tun_pi pi;
    struct ip4 ip4;
};

struct ip4_icmp {
    struct tun_pi pi;
    struct ip4 ip4;
    struct icmp icmp;
};

struct ip4_error {
    struct tun_pi pi;
    struct ip4 ip4;
    struct icmp icmp;
    struct ip4 ip4_em;
};

/**
 * @brief Print an IPv4 packet to the log
 *
 * @param err Bitmask of LOG_OPT to report this packet
 * @param p   struct pkt which encountered the error
 * @param msg string message to include in the log
 */
void log_pkt4(int err, struct pkt *p, const char *msg)
{
	const char *type;
	if	   (gcfg.log_opts & err & LOG_OPT_SELF) 	type = "SELF";
	else if(gcfg.log_opts & err & LOG_OPT_DROP) 	type = "DROP";
	else if(gcfg.log_opts & err & LOG_OPT_REJECT) 	type = "REJECT";
	else if(gcfg.log_opts & err & LOG_OPT_ICMP) 	type = "ICMP";
	else return;

	/* Convert the src / dest IPv4 to strings */
	char saddr[INET_ADDRSTRLEN],daddr[INET_ADDRSTRLEN];
	const char * ret;
	ret = inet_ntop(AF_INET,&p->ip4->src,saddr,sizeof(saddr));
	if(!ret) {
		/* ntop got an error */
		snprintf(saddr, sizeof(saddr), "ERROR:%d", errno);
	}
	ret = inet_ntop(AF_INET,&p->ip4->dest,daddr,sizeof(daddr));
	if(!ret) {
		/* ntop got an error */
		snprintf(daddr, sizeof(daddr), "ERROR:%d", errno);
	}
	/* Build final string */
	int sev = LOG_INFO;
	if(err & (LOG_OPT_DROP | LOG_OPT_REJECT)) sev = LOG_NOTICE;
	slog(sev,"%s: [v4] [%s]->[%s] (%d bytes) (proto %d) %s\n",
		type, saddr, daddr, (p->header_len + p->data_len),p->data_proto,msg);
}

/**
 * @brief Print an IPv6 packet to the log
 *
 * @param err Bitmask of LOG_OPT to report this packet
 * @param p   struct pkt which encountered the error
 * @param msg string message to include in the log
 */
void log_pkt6(int err, struct pkt *p, const char *msg)
{
	const char *type;
	if	   (gcfg.log_opts & err & LOG_OPT_SELF) 	type = "SELF";
	else if(gcfg.log_opts & err & LOG_OPT_DROP) 	type = "DROP";
	else if(gcfg.log_opts & err & LOG_OPT_REJECT) 	type = "REJECT";
	else if(gcfg.log_opts & err & LOG_OPT_ICMP) 	type = "ICMP";
	else return;

	/* Convert the src / dest IPv6 to strings */
	char saddr[INET6_ADDRSTRLEN],daddr[INET6_ADDRSTRLEN];
	const char * ret = inet_ntop(AF_INET6,&p->ip6->src,saddr,sizeof(saddr));
	if(!ret) {
		/* ntop got an error */
		snprintf(saddr, sizeof(saddr), "ERROR:%d", errno);
	}
	ret = inet_ntop(AF_INET6,&p->ip6->dest,daddr,sizeof(daddr));
	if(!ret) {
		/* ntop got an error */
		snprintf(daddr, sizeof(daddr), "ERROR:%d", errno);
	}
	/* Build final string */
	int sev = LOG_INFO;
	if(err & (LOG_OPT_DROP | LOG_OPT_REJECT)) sev = LOG_NOTICE;
	slog(sev,"%s: [v6] [%s]->[%s] (%d bytes) (proto %d) %s\n",
		type, saddr, daddr, (p->header_len + p->data_len),p->data_proto,msg);
}

uint16_t ip_checksum(void *d, uint32_t c)
{
	uint64_t sum = 0xffff;
	const uint8_t *p = (const uint8_t *)d;

	while (c >= 8) {
		uint64_t word;
		memcpy(&word, p, sizeof(word));
		sum += word;
		if (sum < word)
			sum++;
		p += 8;
		c -= 8;
	}

	sum = (sum & 0xffffffff) + (sum >> 32);
	sum = (sum & 0xffffffff) + (sum >> 32);

	if (c >= 4) {
		uint32_t word;
		memcpy(&word, p, sizeof(word));
		sum += word;
		p += 4;
		c -= 4;
	}

	if (c >= 2) {
		uint16_t word;
		memcpy(&word, p, sizeof(word));
		sum += word;
		p += 2;
		c -= 2;
	}

	if (c)
		sum += *p << BIG_LITTLE(8,0);

	while (sum > 0xffff)
		sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

uint16_t ones_add(uint16_t a, uint16_t b)
{
	uint32_t sum = (uint16_t)~a + (uint16_t)~b;

	return ~((sum & 0xffff) + (sum >> 16));
}


uint16_t ip4_checksum(struct ip4 *ip4, uint32_t data_len, uint8_t proto)
{
	uint32_t sum = 0;
	uint16_t *p;
	int i;

	for (i = 0, p = (uint16_t *)&ip4->src; i < 4; ++i)
		sum += *p++;
	sum += htonl(data_len) >> 16;
	sum += htonl(data_len) & 0xffff;
	sum += htons(proto);

	while (sum > 0xffff)
		sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

uint16_t ip6_checksum(struct ip6 *ip6, uint32_t data_len, uint8_t proto)
{
	uint32_t sum = 0;
	uint16_t *p;
	int i;

	for (i = 0, p = ip6->src.s6_addr16; i < 16; ++i)
		sum += *p++;
	sum += htonl(data_len) >> 16;
	sum += htonl(data_len) & 0xffff;
	sum += htons(proto);

	while (sum > 0xffff)
		sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

static uint16_t convert_cksum(struct ip6 *ip6, struct ip4 *ip4)
{
	uint64_t sum = 0;

	sum += ~ip4->src.s_addr;
	sum += ~ip4->dest.s_addr;
	sum += ip6->src.s6_addr32[0];
	sum += ip6->src.s6_addr32[1];
	sum += ip6->src.s6_addr32[2];
	sum += ip6->src.s6_addr32[3];
	sum += ip6->dest.s6_addr32[0];
	sum += ip6->dest.s6_addr32[1];
	sum += ip6->dest.s6_addr32[2];
	sum += ip6->dest.s6_addr32[3];

	/* Fold carry-arounds */
	if(sum > 0xffffffff) sum = (sum & 0xffffffff) + (sum >> 32);
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);

	return sum;
}

static void host_send_icmp4(uint8_t tos, struct in_addr *src,
		struct in_addr *dest, struct icmp *icmp,
		uint8_t *data, uint32_t data_len, int tun_fd)
{
	struct ip4_icmp header;
	struct iovec iov[2];

	TUN_SET_PROTO(&header.pi,  ETH_P_IP);
	header.ip4.ver_ihl = 0x45;
	header.ip4.tos = tos;
	header.ip4.length = htons(sizeof(header.ip4) + sizeof(header.icmp) +
				data_len);
	header.ip4.ident = 0;
	header.ip4.flags_offset = 0;
	header.ip4.ttl = 64;
	header.ip4.proto = 1;
	header.ip4.cksum = 0;
	header.ip4.src = *src;
	header.ip4.dest = *dest;
	header.ip4.cksum = ip4_header_checksum(&header.ip4);
	header.icmp = *icmp;
	header.icmp.cksum = 0;
	header.icmp.cksum = ones_add(ip_checksum(data, data_len),
			ip_checksum(&header.icmp, sizeof(header.icmp)));
#ifdef __linux__
	iov[0].iov_base = &header.ip4;
	iov[0].iov_len = sizeof(header.ip4) + sizeof(header.icmp);
#else
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
#endif
	iov[1].iov_base = data;
	iov[1].iov_len = data_len;
	g_tx_originated_icmp = true;
	tun_writev(tun_fd, iov, data_len ? 2 : 1);
	g_tx_originated_icmp = false;
}

/*
 * Serialized token bucket for originated ICMP errors (RFC 4443 2.4(f) MUST,
 * RFC 1812 4.3.2.8).  Path-MTU signalling (Packet Too Big / Fragmentation
 * Needed) has its own bucket so a TTL-expiry flood cannot starve PMTUD.
 * A short atomic-flag critical section keeps refill and debit consistent.
 */
#define ICMP_RL_DEFAULT_RATE	1000u

struct icmp_rate_limiter {
    atomic_flag lock;
    struct icmp_bucket bucket;
};
enum { ICMP_RL_V4, ICMP_RL_V4_PMTU, ICMP_RL_V6, ICMP_RL_V6_PMTU, ICMP_RL_COUNT };
static struct icmp_rate_limiter g_icmp_rl[ICMP_RL_COUNT] = {
    { .lock = ATOMIC_FLAG_INIT }, { .lock = ATOMIC_FLAG_INIT },
    { .lock = ATOMIC_FLAG_INIT }, { .lock = ATOMIC_FLAG_INIT }
};

void icmp_rate_limit_reset(void)
{
    for (int i = 0; i < ICMP_RL_COUNT; i++) {
        struct icmp_rate_limiter *rl = &g_icmp_rl[i];
        while (atomic_flag_test_and_set_explicit(&rl->lock, memory_order_acquire)) {}
        rl->bucket = (struct icmp_bucket){0};
        atomic_flag_clear_explicit(&rl->lock, memory_order_release);
    }
}

static bool icmp_allow_send(int which)
{
    uint32_t rate = gcfg.icmp_rate_limit;
    if (rate == UINT32_MAX) return true;
    if (!rate) rate = ICMP_RL_DEFAULT_RATE;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t tick = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
    struct icmp_rate_limiter *rl = &g_icmp_rl[which];
    /* Another worker is spending this budget right now: refusing is exactly
     * what a rate limiter does under load, and nobody spins on the flag.
     * icmp_bucket_take() tolerates a tick that is slightly behind last_ms. */
    if (atomic_flag_test_and_set_explicit(&rl->lock, memory_order_acquire))
        return false;
    bool allow = icmp_bucket_take(&rl->bucket, rate, tick);
    atomic_flag_clear_explicit(&rl->lock, memory_order_release);
    return allow;
}

void host_send_icmp4_error(uint8_t type, uint8_t code, uint32_t word,
		struct pkt *orig)
{
	struct icmp icmp;
	uint32_t orig_len;

	if (!orig || !orig->ip4)
		return;

	/* RFC 1812 4.3.2.7: never answer a non-initial fragment. */
	if (ntohs(orig->ip4->flags_offset) & IP4_F_MASK)
		return;

	/* ... nor a packet from/to a broadcast, multicast, loopback or
	 * unspecified address. */
	uint32_t src_h = ntohl(orig->ip4->src.s_addr);
	uint32_t dst_h = ntohl(orig->ip4->dest.s_addr);
	if (src_h == 0 || (src_h >> 24) == 127 || src_h >= 0xe0000000U ||
			dst_h == 0xffffffffU || (dst_h & 0xf0000000U) == 0xe0000000U)
		return;

	/* Don't send ICMP errors in response to ICMP messages other than
	   echo request */
	if (orig->data_proto == 1 && (!orig->icmp || orig->icmp->type != 8))
		return;

	if (!icmp_allow_send(type == 3 && code == 4 ? ICMP_RL_V4_PMTU : ICMP_RL_V4))
		return;

	orig_len = orig->header_len + orig->data_len;
	if (orig_len > 576 - sizeof(struct ip4) - sizeof(struct icmp))
		orig_len = 576 - sizeof(struct ip4) - sizeof(struct icmp);
	icmp.type = type;
	icmp.code = code;
	icmp.word = htonl(word);
	host_send_icmp4(0, &gcfg.local_addr4, &orig->ip4->src, &icmp,
			(uint8_t *)orig->ip4, orig_len, orig->tun_fd);
}

static void host_handle_icmp4(struct pkt *p)
{
	char temp[32];
	p->data += sizeof(struct icmp);
	p->data_len -= sizeof(struct icmp);

	switch (p->icmp->type) {
	case 8:
		p->icmp->type = 0;
		log_pkt4(LOG_OPT_SELF,p,"Echo Request");
		stats_self();
		host_send_icmp4(p->ip4->tos, &p->ip4->dest, &p->ip4->src,
				p->icmp, p->data, p->data_len, p->tun_fd);
		break;
	default:
		sprintf(temp,"ICMP Unknown Type %d",p->icmp->type);
		stats_drop(p->data_len + (uint32_t)sizeof(struct icmp));
		log_pkt4(LOG_OPT_SELF | LOG_OPT_DROP,p,temp);
	}
}


/*
 * RFC 6437 Flow Label for IPv4->IPv6 translation (flow-label compute).
 * A keyed hash of the IPv4 addresses, protocol and, for unfragmented TCP/UDP,
 * the ports gives transit IPv6 ECMP something to balance on.  Fragmented
 * datagrams use the 3-tuple only so every fragment carries the same label.
 * Returns 0 (the RFC 7915 default) unless the mode is enabled.
 */
uint32_t flow_label_4to6(const uint8_t *ip4, uint32_t len)
{
	if (likely(gcfg.flow_label_mode != FLOW_LABEL_COMPUTE) || len < sizeof(struct ip4))
		return 0;
	uint32_t ihl = (uint32_t)(ip4[0] & 15) * 4;
	uint8_t key[20];
	uint32_t proto = ip4[9];
	memcpy(key, &gcfg.rand[4], 4);
	memcpy(key + 4, ip4 + 12, 8);	/* src + dst */
	key[12] = (uint8_t)proto;
	memset(key + 13, 0, 7);
	int fragmented = (ip4[6] & 0x20) || ((ip4[6] & 0x1f) | ip4[7]);
	if (!fragmented && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) &&
			ihl >= sizeof(struct ip4) && len >= ihl + 4)
		memcpy(key + 13, ip4 + ihl, 4);	/* source + destination port */
	uint64_t h = 14695981039346656037ull;
	for (size_t i = 0; i < sizeof(key); i++)
		h = (h ^ key[i]) * 1099511628211ull;
	h ^= h >> 32;
	h *= 0x9e3779b97f4a7c15ull;
	uint32_t label = (uint32_t)(h >> 44) & 0xfffff;
	return label ? label : 1;
}

static void xlate_header_4to6(struct pkt *p, struct ip6 *ip6,
		int payload_length)
{
	ip6->ver_tc_fl = htonl((0x6 << 28) | (p->ip4->tos << 20) |
			flow_label_4to6((const uint8_t *)p->ip4, p->header_len + p->data_len));
	ip6->payload_length = htons(payload_length);
	ip6->next_header = p->data_proto == 1 ? 58 : p->data_proto;
	ip6->hop_limit = p->ip4->ttl;
}

int xlate_payload_4to6(struct pkt *p, struct ip6 *ip6, int em)
{
	uint16_t cksum;

	/* Partial checksums cannot be translated safely on any fragment. */
	uint16_t ip4_frag = ntohs(p->ip4->flags_offset);
	if ((ip4_frag & (IP4_F_MASK | IP4_F_MF)) && p->has_vhdr &&
	    (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
		log_pkt4(LOG_OPT_DROP, p, "Fragmented packet with NEEDS_CSUM rejected");
		return ERROR_DROP;
	}
	/* Noninitial fragments do not contain the transport checksum field. */
	if (ip4_frag & IP4_F_MASK)
		return ERROR_NONE;

	switch (p->data_proto) {
	/* ICMPv4 */
	case 1:
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			log_pkt4(LOG_OPT_DROP, p, "ICMP packet with NEEDS_CSUM rejected");
			return ERROR_DROP;
		}
		cksum = ip6_checksum(ip6, htons(p->ip4->length) -
						p->header_len, 58);
		cksum = ones_add(p->icmp->cksum, cksum);
		if (p->icmp->type == 8) {
			p->icmp->type = 128;
			p->icmp->cksum = ones_add(cksum, (uint16_t)~((128 - 8)<<BIG_LITTLE(8,0)));
		} else {
			p->icmp->type = 129;
			p->icmp->cksum = ones_add(cksum, (uint16_t)~((129 - 0)<<BIG_LITTLE(8,0)));
		}
		return ERROR_NONE;
	/* UDP */
	case 17:
		if (p->data_len < 8) {
			if (em) return ERROR_NONE;
			log_pkt4(LOG_OPT_DROP, p, "Insufficient payload length for UDP Header");
			return ERROR_DROP;
		}
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			if (p->vhdr.csum_start != p->header_len || p->vhdr.csum_offset != 6 ||
			    (uint32_t)p->vhdr.csum_start + p->vhdr.csum_offset + 2 > ntohs(p->ip4->length)) {
				log_pkt4(LOG_OPT_DROP, p, "Invalid UDP checksum offload metadata");
				return ERROR_DROP;
			}
			uint16_t udp_len = ntohs(get_u16(p->data + 4));
			if (udp_len < 8 || udp_len > p->data_len) {
				log_pkt4(LOG_OPT_DROP, p, "Invalid UDP header length");
				return ERROR_DROP;
			}
			if (gcfg.vnet_hdr_sz == 0) {
				put_u16(p->data + 6, 0);
				uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
				                       ip6_checksum(ip6, p->data_len, IPPROTO_UDP));
				if (ck == 0)
					ck = 0xffff;
				put_u16(p->data + 6, ck);
				p->vhdr.flags &= ~VIRTIO_NET_HDR_F_NEEDS_CSUM;
			} else {
				put_u16(p->data + 6, htons(gso_calc_udp_pseudo6(&ip6->src, &ip6->dest, p->data_len)));
			}
			return ERROR_NONE;
		}
		uint16_t orig_udp_ck = get_u16(p->data + 6);
		if (!orig_udp_ck) {
			/* UDP packet has genuinely no checksum */
			if (em) {
				if (gcfg.udp_cksum_mode == UDP_CKSUM_DROP)
					return ERROR_DROP;
				return ERROR_NONE;
			}
			switch(gcfg.udp_cksum_mode) {
			default:
			case UDP_CKSUM_DROP:
				if (!em) log_pkt4(LOG_OPT_DROP, p, "Not configured to handle Zero UDP Checksum");
				return ERROR_DROP;
			case UDP_CKSUM_FWD:
				return ERROR_NONE;
			case UDP_CKSUM_CALC: {
				uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
				                       ip6_checksum(ip6, p->data_len, 17));
				if (ck == 0)
					ck = 0xffff;
				put_u16(p->data + 6, ck);
				return ERROR_NONE;
			}
			}
		}
		break;
	/* TCP */
	case 6:
		if (p->data_len < 20) {
			if (em) return ERROR_NONE;
			log_pkt4(LOG_OPT_DROP, p, "Insufficient payload length for TCP Header");
			return ERROR_DROP;
		}
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			if (p->vhdr.csum_start != p->header_len || p->vhdr.csum_offset != 16 ||
			    (uint32_t)p->vhdr.csum_start + p->vhdr.csum_offset + 2 > ntohs(p->ip4->length)) {
				log_pkt4(LOG_OPT_DROP, p, "Invalid TCP checksum offload metadata");
				return ERROR_DROP;
			}
			uint8_t doff = ((p->data[12] >> 4) & 0x0f) * 4;
			if (doff < 20 || doff > p->data_len) {
				log_pkt4(LOG_OPT_DROP, p, "Invalid TCP data offset");
				return ERROR_DROP;
			}
			if (gcfg.vnet_hdr_sz == 0) {
				put_u16(p->data + 16, 0);
				uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
				                       ip6_checksum(ip6, p->data_len, IPPROTO_TCP));
				put_u16(p->data + 16, ck);
				p->vhdr.flags &= ~VIRTIO_NET_HDR_F_NEEDS_CSUM;
			} else {
				put_u16(p->data + 16, htons(gso_calc_tcp_pseudo6(&ip6->src, &ip6->dest, p->data_len)));
			}
			return ERROR_NONE;
		}
		break;
	/* UDP-Lite (RFC 3828) & DCCP (RFC 4340) */
	case IPPROTO_DCCP:
	case IPPROTO_UDPLITE:
		if (p->data_len < (p->data_proto == IPPROTO_DCCP ? 12 : 8)) {
			if (em) return ERROR_NONE;
			log_pkt4(LOG_OPT_DROP, p, "Insufficient payload length for transport header");
			return ERROR_DROP;
		}
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			log_pkt4(LOG_OPT_DROP, p, "Unsupported protocol for checksum offload");
			return ERROR_DROP;
		}
		if (p->data_proto == IPPROTO_UDPLITE && get_u16(p->data + 6) == 0) {
			if (em) return ERROR_NONE;
			log_pkt4(LOG_OPT_DROP, p, "Zero checksum in UDP-Lite header");
			return ERROR_DROP;
		}
		break;
	/* Any other protocol */
	default:
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			log_pkt4(LOG_OPT_DROP, p, "Unsupported protocol for checksum offload");
			return ERROR_DROP;
		}
		return ERROR_NONE;
	}
	/* Calculate checksum adjustment (RFC 1624 incremental update) */
	uint32_t csum_off = (p->data_proto == IPPROTO_TCP) ? 16 : 6;
	uint16_t adj_ck = ones_add(get_u16(p->data + csum_off), ~convert_cksum(ip6, p->ip4));
	if ((p->data_proto == IPPROTO_UDP || p->data_proto == IPPROTO_UDPLITE) && adj_ck == 0)
		adj_ck = 0xffff;
	put_u16(p->data + csum_off, adj_ck);
	return ERROR_NONE;
}

static void xlate_4to6_data(struct pkt *p)
{
	struct ip6_data header;
	struct iovec iov[2];
	int no_frag_hdr = 0;
	uint16_t off = ntohs(p->ip4->flags_offset);
	uint32_t frag_size;
	int ret;

	frag_size = gcfg.ipv6_offlink_mtu;
	if (frag_size > gcfg.mtu)
		frag_size = gcfg.mtu;
	frag_size -= sizeof(struct ip6);

	ret = map_ip4_to_ip6(&header.ip6.dest, &p->ip4->dest);
	if (ret == ERROR_REJECT) {
		stats_drop(p->data_len);
		log_pkt4(LOG_OPT_REJECT,p,"Unable to map destination address");
		host_send_icmp4_error(3, 1, 0, p);

		return;
	}
	else if(ret == ERROR_DROP) {
		stats_drop(p->data_len);
		log_pkt4(LOG_OPT_DROP,p,"Unable to map destination address");
		return;
	}

	ret = map_ip4_to_ip6(&header.ip6.src, &p->ip4->src);
	if (ret == ERROR_REJECT) {
		stats_drop(p->data_len);
		log_pkt4(LOG_OPT_REJECT,p,"Unable to map source address");
		host_send_icmp4_error(3, 10, 0, p);
		return;
	}
	else if(ret == ERROR_DROP) {
		stats_drop(p->data_len);
		log_pkt4(LOG_OPT_DROP,p,"Unable to map source address");
		return;
	}

	/* We do not respect the DF flag for IP4 packets that are already
	   fragmented, because the IP6 fragmentation header takes an extra
	   eight bytes, which we don't have space for because the IP4 source
	   thinks the MTU is only 20 bytes smaller than the actual MTU on
	   the IP6 side.  (E.g. if the IP6 MTU is 1496, the IP4 source thinks
	   the path MTU is 1476, which means it sends fragments with 1456
	   bytes of fragmented payload.  Translating this to IP6 requires
	   40 bytes of IP6 header + 8 bytes of fragmentation header +
	   1456 bytes of payload == 1504 bytes.) */
	if ((off & (IP4_F_MASK | IP4_F_MF)) == 0) {
		if (off & IP4_F_DF) {
			if (sizeof(struct ip6) + p->data_len > gcfg.mtu) {
				stats_drop(p->data_len);
				log_pkt4(LOG_OPT_ICMP,p,"Packet Too Big");
				host_send_icmp4_error(3, 4, gcfg.mtu - MTU_ADJ, p);
				return;
			}
			no_frag_hdr = 1;
		} else if (p->data_len <= frag_size) {
			no_frag_hdr = 1;
		}
	}

	xlate_header_4to6(p, &header.ip6, p->data_len);
	--header.ip6.hop_limit;

	if (xlate_payload_4to6(p, &header.ip6,0) < 0) {
		stats_drop(p->data_len);
		return;
	}

	TUN_SET_PROTO(&header.pi,  ETH_P_IPV6);

	if (no_frag_hdr) {
#ifdef __linux__
		uint8_t *out = p->data - sizeof(struct ip6);
		memcpy(out, &header.ip6, sizeof(struct ip6));
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) &&
				(p->data_proto == IPPROTO_TCP || p->data_proto == IPPROTO_UDP)) {
			struct virtio_net_hdr_raw out_vhdr = p->vhdr;
			out_vhdr.gso_type = VIRTIO_NET_HDR_GSO_NONE;
			out_vhdr.csum_start = sizeof(struct ip6);
			out_vhdr.csum_offset = p->data_proto == IPPROTO_UDP ? 6 : 16;
			tun_write_vnet_inplace(p->tun_fd, &out_vhdr, out, sizeof(struct ip6) + p->data_len);
		} else {
			tun_write_vnet_inplace(p->tun_fd, NULL, out, sizeof(struct ip6) + p->data_len);
		}
#else
		iov[0].iov_base = &header;
		iov[0].iov_len = sizeof(struct tun_pi) + sizeof(struct ip6);
		iov[1].iov_base = p->data;
		iov[1].iov_len = p->data_len;

		tun_writev(p->tun_fd, iov, 2);
#endif
	} else {
		/* If packet had NEEDS_CSUM, complete it before fragmenting */
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) &&
		    (p->data_proto == IPPROTO_UDP || p->data_proto == IPPROTO_TCP)) {
			uint32_t csum_off = (p->data_proto == IPPROTO_UDP ? 6 : 16);
			if (p->data_len < csum_off + 2)
				return;
			put_u16(p->data + csum_off, 0); /* Remove the pseudoheader seed before a full checksum. */
			uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
			                       ip6_checksum(&header.ip6, p->data_len, p->data_proto));
			if (p->data_proto == IPPROTO_UDP && ck == 0)
				ck = 0xffff;
			put_u16(p->data + csum_off, ck);
			p->vhdr.flags &= ~VIRTIO_NET_HDR_F_NEEDS_CSUM;
		}

		header.ip6_frag.next_header = header.ip6.next_header;
		header.ip6_frag.reserved = 0;
		header.ip6_frag.ident = htonl(ntohs(p->ip4->ident));

		header.ip6.next_header = 44;

#ifdef __linux__
		iov[0].iov_base = &header.ip6;
		iov[0].iov_len = sizeof(struct ip6) + sizeof(struct ip6_frag);
#else
		iov[0].iov_base = &header;
		iov[0].iov_len = sizeof(header);
#endif

		off = (off & IP4_F_MASK) * 8;
		frag_size = (frag_size - sizeof(header.ip6_frag)) & ~7;

		while (p->data_len > 0) {
			if (p->data_len < frag_size)
				frag_size = p->data_len;

			header.ip6.payload_length =
				htons(sizeof(struct ip6_frag) + frag_size);
			header.ip6_frag.offset_flags = htons(off);

			iov[1].iov_base = p->data;
			iov[1].iov_len = frag_size;

			p->data += frag_size;
			p->data_len -= frag_size;
			off += frag_size;

			if (p->data_len || (p->ip4->flags_offset &
							htons(IP4_F_MF)))
				header.ip6_frag.offset_flags |= htons(IP6_F_MF);

			if (tun_writev(p->tun_fd, iov, 2) < 0)
				return;
		}
	}
}

static int parse_ip4(struct pkt *p, int em)
{
	/* Not long enough for IPv4 header: bail out before touching any field
	 * (log_pkt4 would read 20 bytes past the end of the frame). */
	if (p->data_len < sizeof(struct ip4))
		return ERROR_DROP;

	p->ip4 = (struct ip4 *)(p->data);

	/* Read IHL field for actual header len */
	p->header_len = (p->ip4->ver_ihl & 0x0f) * 4;

	if ((p->ip4->ver_ihl >> 4) != 4 || p->header_len < sizeof(struct ip4) ||
			p->data_len < p->header_len ||
			ntohs(p->ip4->length) < p->header_len ||
			(validate_ip4_addr(&p->ip4->src) == ERROR_DROP) ||
			(validate_ip4_addr(&p->ip4->dest) == ERROR_DROP)) {
		log_pkt4(LOG_OPT_DROP,p,"IP Header Invalid");
		return ERROR_DROP;
	}

	if (p->data_len > ntohs(p->ip4->length))
		p->data_len = ntohs(p->ip4->length);

	p->data += p->header_len;
	p->data_len -= p->header_len;
	p->data_proto = p->ip4->proto;

	if (p->data_proto == 1) { /* ICMPv4 */
		if (!em && (p->ip4->flags_offset & htons(IP4_F_MASK | IP4_F_MF))) {
			log_pkt4(LOG_OPT_DROP,p,"ICMP Fragmented");
			return ERROR_DROP;
		}
		if (p->data_len < sizeof(struct icmp)) {
			log_pkt4(LOG_OPT_DROP,p,"ICMP Header Length");
			return ERROR_DROP;
		}
		p->icmp = (struct icmp *)(p->data);
	} else if(p->data_proto == 0 ||  /* IPv6 Hop By Hop */
		      p->data_proto == 43 || /* IPv6 Routing Header */
		      p->data_proto == 44 || /* IPv6 Fragment Header */
		      p->data_proto == 58 || /* IPv6 ICMPv6 */
			  p->data_proto == 60) { /* IPv6 Destination Options Header */
		log_pkt4(LOG_OPT_DROP,p,"IPv4 Packet with IPv6-Only Proto");
		return ERROR_DROP;
	} else {
		if (!em && (p->ip4->flags_offset & htons(IP4_F_MF)) &&
				(p->data_len & 0x7)) {
			log_pkt4(LOG_OPT_DROP,p,"Fragment Misalignment");
			return ERROR_DROP;
		}

		if ((uint32_t)((ntohs(p->ip4->flags_offset) & IP4_F_MASK) * 8) +
				p->data_len > 65535) {
			log_pkt4(LOG_OPT_DROP,p,"Fragment Exceeds Max Length");
			return ERROR_DROP;
		}
	}

	return 0;
}

/* Estimates the most likely MTU of the link that the datagram in question was
 * too large to fit through, using the algorithm from RFC 1191. */
static unsigned int est_mtu(unsigned int too_big)
{
	static const unsigned int table[] = {
		65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 0
	};
	int i;

	for (i = 0; table[i]; ++i)
		if (too_big > table[i])
			return table[i];
	return 68;
}

static void xlate_4to6_icmp_error(struct pkt *p)
{
	struct ip6_error header;
	struct iovec iov[4];
	struct pkt p_em;
	uint32_t mtu;
	uint16_t em_len;
	char temp[64];
	const uint8_t *ext_ptr = NULL;	/* RFC 4884 extension structure */
	uint32_t ext_len = 0;
	static const uint8_t zero_pad[128];

	memset(&p_em, 0, sizeof(p_em));
	p_em.data = p->data + sizeof(struct icmp);
	p_em.data_len = p->data_len - sizeof(struct icmp);

	if (p->icmp->type == 3 || p->icmp->type == 11 || p->icmp->type == 12) {
		em_len = (ntohl(p->icmp->word) >> 14) & 0x3fc;
		if (em_len) {
			if (p_em.data_len < em_len) {
				log_pkt4(LOG_OPT_DROP,p,"ICMP Option Length and Packet Too Short");
				stats_drop(p->data_len);
				return;
			}
			if (p_em.data_len > em_len) {
				ext_ptr = p_em.data + em_len;
				ext_len = p_em.data_len - em_len;
			}
			p_em.data_len = em_len;
		}
	}

	if (parse_ip4(&p_em, 1) < 0) {
		log_pkt4(LOG_OPT_DROP,p,"Failed to parse em packet");
		stats_drop(p->data_len);
		return;
	}

	if (p_em.data_proto == 1 && p_em.icmp->type != 8) {
		log_pkt4(LOG_OPT_DROP,p,"ICMP Error of ICMP Error");
		stats_drop(p->data_len);
		return;
	}

	uint16_t em_off = ntohs(p_em.ip4->flags_offset);
	size_t em_frag_len = (em_off & (IP4_F_MASK | IP4_F_MF)) ? sizeof(struct ip6_frag) : 0;
	if (sizeof(struct ip6) * 2 + sizeof(struct icmp) + em_frag_len + p_em.data_len > MTU_MIN)
		p_em.data_len = MTU_MIN - sizeof(struct ip6) * 2 -
						sizeof(struct icmp) - em_frag_len;

	if (map_ip4_to_ip6(&header.ip6_em.src, &p_em.ip4->src) ||
			map_ip4_to_ip6(&header.ip6_em.dest,
					&p_em.ip4->dest)) {
		log_pkt4(LOG_OPT_DROP,p,"ICMP Failed to map em src or em dest");
		stats_drop(p->data_len);
		return;
	}

	uint32_t em_payload_len = (uint32_t)(ntohs(p_em.ip4->length) - p_em.header_len) + (uint32_t)em_frag_len;
	if (em_payload_len > UINT16_MAX)
		em_payload_len = UINT16_MAX;
	xlate_header_4to6(&p_em, &header.ip6_em, (int)em_payload_len);
	/* The quoted datagram is only evidence for the sender: never derive a
	 * Flow Label for it (RFC 6437), it did not carry one. */
	header.ip6_em.ver_tc_fl &= htonl(~0x000fffffu);
	if (em_frag_len) {
		header.ip6_em_frag.next_header = header.ip6_em.next_header;
		header.ip6_em_frag.reserved = 0;
		header.ip6_em_frag.offset_flags = htons(((em_off & IP4_F_MASK) << 3) |
		                                        ((em_off & IP4_F_MF) ? IP6_F_MF : 0));
		header.ip6_em_frag.ident = htonl(ntohs(p_em.ip4->ident));
		header.ip6_em.next_header = 44;
	}

	switch (p->icmp->type) {
	case 3: /* Destination Unreachable */
		header.icmp.type = 1; /* Destination Unreachable */
		header.icmp.word = 0;
		switch (p->icmp->code) {
		case 0: /* Network Unreachable */
			dummy();
		case 1: /* Host Unreachable */
			dummy();
		case 5: /* Source Route Failed */
			dummy();
		case 6:
			dummy();
		case 7:
			dummy();
		case 8:
			dummy();
		case 11:
			dummy();
		case 12:
			header.icmp.code = 0; /* No route to destination */
			break;
		case 2: /* Protocol Unreachable */
			header.icmp.type = 4;
			header.icmp.code = 1;
			header.icmp.word = htonl(6);
			break;
		case 3: /* Port Unreachable */
			header.icmp.code = 4; /* Port Unreachable */
			break;
		case 4: /* Fragmentation needed and DF set */
			header.icmp.type = 2;
			header.icmp.code = 0;
			mtu = ntohl(p->icmp->word) & 0xffff;
			if (mtu < 68)
				mtu = est_mtu(ntohs(p_em.ip4->length));
			mtu += MTU_ADJ;
			/* Path MTU > our own MTU */
			if (mtu > gcfg.mtu)
				mtu = gcfg.mtu;
			/* Set MTU to 1280 to prevent generation of atomic fragments */
			if (mtu < MTU_MIN) {
				mtu = MTU_MIN;
			}
			header.icmp.word = htonl(mtu);
			break;
		case 9:
			dummy();
		case 10:
			dummy();
		case 13:
			dummy();
		case 15:
			header.icmp.code = 1; /* Administratively prohibited */
			break;
		default:
			sprintf(temp,"ICMP Unknown Dest Unreach Code %d",p->icmp->code);
			log_pkt4(LOG_OPT_DROP,p,temp);
			stats_drop(p->data_len);
			return;
		}
		break;
	case 11: /* Time Exceeded */
		header.icmp.type = 3; /* Time Exceeded */
		header.icmp.code = p->icmp->code;
		header.icmp.word = 0;
		break;
	case 12: /* Parameter Problem */
		if (p->icmp->code != 0 && p->icmp->code != 2) {
			log_pkt4(LOG_OPT_DROP,p,"Parameter Problem Invalid Code");
			stats_drop(p->data_len);
			return;
		}
		static const int32_t new_ptr_tbl[] = {0,1,4,4,-1,-1,-1,-1,7,6,-1,-1,8,8,8,8,24,24,24,24};
		uint32_t old_ptr = (uint32_t)ntohl(p->icmp->word) >> 24;
		if(old_ptr > 19) {
			log_pkt4(LOG_OPT_DROP,p,"Parameter Problem Invalid Pointer");
			stats_drop(p->data_len);
			return;
		}
		if(new_ptr_tbl[old_ptr] < 0) {
			log_pkt4(LOG_OPT_DROP,p,"Parameter Problem Not Translatable");
			stats_drop(p->data_len);
			return;
		}
		header.icmp.type = 4;
		header.icmp.code = 0;
		header.icmp.word = htonl(new_ptr_tbl[old_ptr]);
		break;
	default:
		sprintf(temp,"ICMP Unknown Type %d",p->icmp->type);
		log_pkt4(LOG_OPT_DROP,p,temp);
		stats_drop(p->data_len);
		return;
	}

	if (xlate_payload_4to6(&p_em, &header.ip6_em,1) < 0) {
		log_pkt4(LOG_OPT_DROP,p,"Unable to translate ICMP embedded payload");
		stats_drop(p->data_len);
		return;
	}

	if (map_ip4_to_ip6(&header.ip6.src, &p->ip4->src)) {
		log_pkt4(LOG_OPT_DROP,p,"Need to rely on fake source");
		//Fake source IP is our own IP
		header.ip6.src = gcfg.local_addr6;
	}

	if (map_ip4_to_ip6(&header.ip6.dest, &p->ip4->dest)) {
		log_pkt4(LOG_OPT_DROP,p,"Unable to map destination address");
		stats_drop(p->data_len);
		return;
	}

	/* RFC 4884 / RFC 7915 4.2: carry the extension structure across.  The
	 * ICMPv6 original datagram must be zero-padded to a multiple of 8
	 * octets and be at least 128 octets; the Length attribute counts
	 * 8-octet units in the top byte of the ICMPv6 reserved word. */
	uint32_t pad_len = 0;
	if (ext_len >= 4 && (header.icmp.type == 1 || header.icmp.type == 3)) {
		uint32_t orig_v6 = (uint32_t)(sizeof(header.ip6_em) + em_frag_len + p_em.data_len);
		uint32_t target = orig_v6 < 128 ? 128 : ((orig_v6 + 7u) & ~7u);
		if (target / 8 <= 255 &&
		    sizeof(header.ip6) + sizeof(header.icmp) + target + ext_len <= MTU_MIN) {
			pad_len = target - orig_v6;
			header.icmp.word = htonl((target / 8) << 24);
		} else {
			ext_len = 0;
		}
	} else {
		ext_len = 0;
	}

	xlate_header_4to6(p, &header.ip6,
		sizeof(header.icmp) + sizeof(header.ip6_em) + em_frag_len + p_em.data_len +
		pad_len + ext_len);
	--header.ip6.hop_limit;

	/* Zero padding adds nothing, and the padded original datagram is
	 * 8-aligned, so the extension sum is independent of data_len parity. */
	uint16_t em_sum = ip_checksum(p_em.data, p_em.data_len);
	if (ext_len)
		em_sum = ones_add(em_sum, ip_checksum((void *)ext_ptr, ext_len));

	header.icmp.cksum = 0;
	header.icmp.cksum = ones_add(ip6_checksum(&header.ip6,
					ntohs(header.ip6.payload_length), 58),
			ones_add(ip_checksum(&header.icmp,
						sizeof(header.icmp) +
						sizeof(header.ip6_em) + em_frag_len),
				em_sum));

	TUN_SET_PROTO(&header.pi,  ETH_P_IPV6);

#ifdef __linux__
	iov[0].iov_base = &header.ip6;
	iov[0].iov_len = sizeof(header.ip6) + sizeof(header.icmp) + sizeof(header.ip6_em) + em_frag_len;
#else
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(struct tun_pi) + sizeof(header.ip6) + sizeof(header.icmp) + sizeof(header.ip6_em) + em_frag_len;
#endif
	iov[1].iov_base = p_em.data;
	iov[1].iov_len = p_em.data_len;
	int iovcnt = 2;
	if (pad_len) {
		iov[iovcnt].iov_base = (void *)zero_pad;
		iov[iovcnt++].iov_len = pad_len;
	}
	if (ext_len) {
		iov[iovcnt].iov_base = (void *)ext_ptr;
		iov[iovcnt++].iov_len = ext_len;
	}

	tun_writev(p->tun_fd, iov, iovcnt);
}

void handle_ip4(struct pkt *p)
{
	if (p->has_vhdr && (p->vhdr.gso_type & ~VIRTIO_NET_HDR_GSO_ECN) != VIRTIO_NET_HDR_GSO_NONE) {
		p->gso_sent_payload = 0;
		p->gso_unsent_segments = 0;
		if (gcfg.tun_offload_effective != TUN_OFFLOAD_OFF) {
			uint8_t gtype = p->vhdr.gso_type & ~VIRTIO_NET_HDR_GSO_ECN;
			if (gtype == VIRTIO_NET_HDR_GSO_TCPV4) {
				if (gso_translate_tcp_4to6(p) == 0)
					return;
			} else if (gtype == VIRTIO_NET_HDR_GSO_UDP_L4) {
				if (gso_translate_udp_4to6(p) == 0)
					return;
			}
		}
		/* A rejected or partially emitted GSO aggregate is never a plain packet;
		 * count only the payload that was not already sent. */
		stats_drop(p->data_len - (p->gso_sent_payload < p->data_len ? p->gso_sent_payload : p->data_len));
		stats_gso_drop_segments(gso_unsent_estimate(p));
		return;
	}

	if (unlikely(parse_ip4(p, 0) < 0)) {
		stats_drop(p->data_len);
		return; //error already logged
	}
	if (unlikely(p->ip4->ttl == 0 ||
			ip_checksum(p->ip4, p->header_len) ||
			p->header_len + p->data_len != ntohs(p->ip4->length))) {
		stats_drop(p->data_len);
		log_pkt4(LOG_OPT_DROP,p,"IP Header Invalid");
		return;
	}

	if (unlikely(p->icmp && ip_checksum(p->data, p->data_len))) {
		stats_drop(p->data_len);
		log_pkt4(LOG_OPT_DROP,p,"ICMP Invalid Checksum");
		return;
	}

	if (unlikely(p->ip4->dest.s_addr == gcfg.local_addr4.s_addr)) {
		if (p->data_proto == 1)
			host_handle_icmp4(p);
		else {
			stats_drop(p->data_len);
			log_pkt4(LOG_OPT_SELF | LOG_OPT_REJECT,p,"Unknown protocol to self");
			host_send_icmp4_error(3, 2, 0, p);
		}
	} else {
		if (unlikely(p->ip4->ttl == 1)) {
			stats_drop(p->data_len);
			log_pkt4(LOG_OPT_ICMP,p,"Time Exceeded");
			host_send_icmp4_error(11, 0, 0, p);
			return;
		}

		if (likely(p->data_proto != 1 || p->icmp->type == 8 ||
				p->icmp->type == 0))
			xlate_4to6_data(p);
		else
			xlate_4to6_icmp_error(p);
	}
}

static void host_send_icmp6(uint8_t tc, struct in6_addr *src,
		struct in6_addr *dest, struct icmp *icmp,
		uint8_t *data, uint32_t data_len, int tun_fd)
{
	struct ip6_icmp header;
	struct iovec iov[2];

	TUN_SET_PROTO(&header.pi,  ETH_P_IPV6);
	header.ip6.ver_tc_fl = htonl((0x6 << 28) | (tc << 20));
	header.ip6.payload_length = htons(sizeof(header.icmp) + data_len);
	header.ip6.next_header = 58;
	header.ip6.hop_limit = 64;
	header.ip6.src = *src;
	header.ip6.dest = *dest;
	header.icmp = *icmp;
	header.icmp.cksum = 0;
	header.icmp.cksum = ones_add(ip_checksum(data, data_len),
			ip_checksum(&header.icmp, sizeof(header.icmp)));
	header.icmp.cksum = ones_add(header.icmp.cksum,
			ip6_checksum(&header.ip6,
					data_len + sizeof(header.icmp), 58));
#ifdef __linux__
	iov[0].iov_base = &header.ip6;
	iov[0].iov_len = sizeof(header.ip6) + sizeof(header.icmp);
#else
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
#endif
	iov[1].iov_base = data;
	iov[1].iov_len = data_len;
	g_tx_originated_icmp = true;
	tun_writev(tun_fd, iov, data_len ? 2 : 1);
	g_tx_originated_icmp = false;
}

void host_send_icmp6_error(uint8_t type, uint8_t code, uint32_t word,
				struct pkt *orig)
{
	struct icmp icmp;
	uint32_t orig_len;

	if (!orig || !orig->ip6)
		return;

	/* RFC 4443 2.4(e): no errors for unspecified/multicast sources, nor
	 * for multicast destinations, except Packet Too Big and Parameter
	 * Problem code 2 (e.3). */
	if (IN6_IS_ADDR_UNSPECIFIED(&orig->ip6->src) ||
			orig->ip6->src.s6_addr[0] == 0xff)
		return;
	if (orig->ip6->dest.s6_addr[0] == 0xff &&
			!(type == 2 || (type == 4 && code == 2)))
		return;

	/* Don't send ICMP errors in response to ICMP messages other than
	   echo request */
	if (orig->data_proto == 58 && (!orig->icmp || orig->icmp->type != 128))
		return;

	if (!icmp_allow_send(type == 2 ? ICMP_RL_V6_PMTU : ICMP_RL_V6))
		return;

	orig_len = sizeof(struct ip6) + orig->header_len + orig->data_len;
	if (orig_len > MTU_MIN - sizeof(struct ip6) - sizeof(struct icmp))
		orig_len = MTU_MIN - sizeof(struct ip6) - sizeof(struct icmp);
	icmp.type = type;
	icmp.code = code;
	icmp.word = htonl(word);
	host_send_icmp6(0, &gcfg.local_addr6, &orig->ip6->src, &icmp,
			(uint8_t *)orig->ip6, orig_len, orig->tun_fd);
}

static void host_handle_icmp6(struct pkt *p)
{
	char temp[32];
	p->data += sizeof(struct icmp);
	p->data_len -= sizeof(struct icmp);

	switch (p->icmp->type) {
	case 128:
		p->icmp->type = 129;
		log_pkt6(LOG_OPT_SELF,p,"Echo Request");
		stats_self();
		host_send_icmp6((ntohl(p->ip6->ver_tc_fl) >> 20) & 0xff,
				&p->ip6->dest, &p->ip6->src,
				p->icmp, p->data, p->data_len, p->tun_fd);
		break;
	default:
		sprintf(temp,"ICMP Unknown Type %d",p->icmp->type);
		stats_drop(p->data_len + (uint32_t)sizeof(struct icmp));
		log_pkt6(LOG_OPT_SELF | LOG_OPT_DROP,p,temp);
		break;
	}
}

#include <stdatomic.h>

/* Lock-free IPv4 identification generator across worker threads.
 *
 * RFC 7915 §5.1: For non-fragmented IPv6 packets whose outgoing IPv4 total length
 * is <= 1260 bytes, DF is cleared (DF=0) and an IPv4 ID is generated.
 *
 * RFC 6864 §4.3: Datagrams with DF=0 (or fragmented) are NON-ATOMIC datagrams.
 * For non-atomic datagrams, the IPv4 Identification field MUST be unique for a
 * given (source, destination, protocol) tuple within the Maximum Datagram
 * Lifetime (MDL).
 *
 * In a stateless translator without per-flow state tables, uniqueness across all
 * concurrent flows is maintained by advancing a global monotonic 16-bit sequence.
 * We atomically reserve one ID for scalar packets or a consecutive range for an
 * immediately emitted UDP aggregate. The finite 16-bit space still wraps;
 * this allocator does not guarantee uniqueness over an unbounded MDL.
 * This eliminates thread-local block leases, preventing slow threads from holding
 * stale ID blocks that could collide when fast threads cycle through 65,536 values.
 * Every generated ID within any rolling window of 65,536 allocations is strictly
 * distinct across all worker threads.
 */
static _Atomic uint16_t global_ip4_ident = 0xb00b;

void set_ip4_ident_counter(uint16_t val)
{
	atomic_store_explicit(&global_ip4_ident, val, memory_order_relaxed);
}

uint16_t next_ip4_ident(void)
{
	return reserve_ip4_ident(1);
}

uint16_t reserve_ip4_ident(uint16_t count)
{
	return atomic_fetch_add_explicit(&global_ip4_ident, count, memory_order_relaxed);
}

static void xlate_header_6to4(struct pkt *p, struct ip4 *ip4,
		int payload_length)
{
	ip4->ver_ihl = 0x45;
	ip4->tos = (ntohl(p->ip6->ver_tc_fl) >> 20) & 0xff;
	ip4->length = htons(sizeof(struct ip4) + payload_length);
	/* Have an IPv6 fragment header, translate to a v4 fragment */
	if (p->ip6_frag) {
		ip4->ident = htons(ntohl(p->ip6_frag->ident) & 0xffff);
		ip4->flags_offset =
			htons(ntohs(p->ip6_frag->offset_flags) >> 3);
		if (p->ip6_frag->offset_flags & htons(IP6_F_MF))
			ip4->flags_offset |= htons(IP4_F_MF);
		/* Always clear DF bit */
		ip4->flags_offset &= ~htons(IP4_F_DF);
	/* RFC 7915 §5.1: If the incoming IPv6 packet does not include a Fragment Header:
	 * Set DF to 0 if the outgoing IPv4 Total Length <= 1260 (and generate IPv4 ID);
	 * otherwise, set DF to 1 and ID to 0. */
	} else if (sizeof(struct ip4) + payload_length <= 1260) {
		ip4->ident = htons(next_ip4_ident());
		ip4->flags_offset = 0;
	} else {
		ip4->ident = 0;
		ip4->flags_offset = htons(IP4_F_DF);
	}
	ip4->ttl = p->ip6->hop_limit;
	ip4->proto = p->data_proto == 58 ? 1 : p->data_proto;
	ip4->cksum = 0;
}

int xlate_payload_6to4(struct pkt *p, struct ip4 *ip4, int em)
{
	uint16_t cksum;

	/* Partial checksums cannot be translated safely on any fragment. */
	uint16_t ip6_frag = p->ip6_frag ? ntohs(p->ip6_frag->offset_flags) : 0;
	if (p->ip6_frag && (ip6_frag & (IP6_F_MASK | IP6_F_MF)) && p->has_vhdr &&
	    (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
		log_pkt6(LOG_OPT_DROP, p, "Fragmented packet with NEEDS_CSUM rejected");
		return ERROR_DROP;
	}
	/* Noninitial fragments do not contain the transport checksum field. */
	if (p->ip6_frag && (ip6_frag & IP6_F_MASK))
		return ERROR_NONE;

	switch (p->data_proto) {
	/* ICMPv6 */
	case 58:
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			log_pkt6(LOG_OPT_DROP, p, "ICMPv6 packet with NEEDS_CSUM rejected");
			return ERROR_DROP;
		}
		cksum = ~ip6_checksum(p->ip6, htons(p->ip6->payload_length) -
							p->header_len, 58);
		cksum = ones_add(p->icmp->cksum, cksum);
		if (p->icmp->type == 128) {
			p->icmp->type = 8;
			p->icmp->cksum = ones_add(cksum, (128 - 8)<<BIG_LITTLE(8,0));
		} else {
			p->icmp->type = 0;
			p->icmp->cksum = ones_add(cksum, (129 - 0)<<BIG_LITTLE(8,0));
		}
		return ERROR_NONE;
	/* UDP */
	case 17:
		if (p->data_len < 8) {
			if (em) return ERROR_NONE;
			log_pkt6(LOG_OPT_DROP, p, "Insufficient UDP Header Length");
			return ERROR_DROP;
		}
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			if (p->vhdr.csum_start != sizeof(struct ip6) + p->header_len || p->vhdr.csum_offset != 6 ||
			    (uint32_t)p->vhdr.csum_start + p->vhdr.csum_offset + 2 > sizeof(struct ip6) + ntohs(p->ip6->payload_length)) {
				log_pkt6(LOG_OPT_DROP, p, "Invalid UDP checksum offload metadata");
				return ERROR_DROP;
			}
			uint16_t udp_len = ntohs(get_u16(p->data + 4));
			if (udp_len < 8 || udp_len > p->data_len) {
				log_pkt6(LOG_OPT_DROP, p, "Invalid UDP header length");
				return ERROR_DROP;
			}
			if (gcfg.vnet_hdr_sz == 0) {
				put_u16(p->data + 6, 0);
				uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
				                       ip4_checksum(ip4, p->data_len, IPPROTO_UDP));
				if (ck == 0)
					ck = 0xffff;
				put_u16(p->data + 6, ck);
				p->vhdr.flags &= ~VIRTIO_NET_HDR_F_NEEDS_CSUM;
			} else {
				put_u16(p->data + 6, htons(gso_calc_udp_pseudo4(&ip4->src, &ip4->dest, p->data_len)));
			}
			return ERROR_NONE;
		}
		uint16_t orig_udp_ck = get_u16(p->data + 6);
		if (!orig_udp_ck) {
			/* UDP packet has no checksum */
			if (em) {
				if (gcfg.udp_cksum_mode == UDP_CKSUM_DROP)
					return ERROR_DROP;
				return ERROR_NONE;
			}
			switch(gcfg.udp_cksum_mode) {
			default:
			case UDP_CKSUM_DROP:
				if (!em) log_pkt6(LOG_OPT_DROP, p, "UDP Zero Checksum");
				return ERROR_DROP;
			case UDP_CKSUM_FWD:
				return ERROR_NONE;
			case UDP_CKSUM_CALC: {
				uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
				                       ip4_checksum(ip4, p->data_len, p->data_proto));
				if (ck == 0)
					ck = 0xffff;
				put_u16(p->data + 6, ck);
				return ERROR_NONE;
			}
			}
		}
		break;
	/* TCP */
	case 6:
		if (p->data_len < 20) {
			if (em) return ERROR_NONE;
			log_pkt6(LOG_OPT_DROP, p, "Insufficient TCP Header Length");
			return ERROR_DROP;
		}
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			if (p->vhdr.csum_start != sizeof(struct ip6) + p->header_len || p->vhdr.csum_offset != 16 ||
			    (uint32_t)p->vhdr.csum_start + p->vhdr.csum_offset + 2 > sizeof(struct ip6) + ntohs(p->ip6->payload_length)) {
				log_pkt6(LOG_OPT_DROP, p, "Invalid TCP checksum offload metadata");
				return ERROR_DROP;
			}
			uint8_t doff = ((p->data[12] >> 4) & 0x0f) * 4;
			if (doff < 20 || doff > p->data_len) {
				log_pkt6(LOG_OPT_DROP, p, "Invalid TCP data offset");
				return ERROR_DROP;
			}
			if (gcfg.vnet_hdr_sz == 0) {
				put_u16(p->data + 16, 0);
				uint16_t ck = ones_add(ip_checksum(p->data, p->data_len),
				                       ip4_checksum(ip4, p->data_len, IPPROTO_TCP));
				put_u16(p->data + 16, ck);
				p->vhdr.flags &= ~VIRTIO_NET_HDR_F_NEEDS_CSUM;
			} else {
				put_u16(p->data + 16, htons(gso_calc_tcp_pseudo4(&ip4->src, &ip4->dest, p->data_len)));
			}
			return ERROR_NONE;
		}
		break;
	/* UDP-Lite (RFC 3828) & DCCP (RFC 4340) */
	case IPPROTO_DCCP:
	case IPPROTO_UDPLITE:
		if (p->data_len < (p->data_proto == IPPROTO_DCCP ? 12 : 8)) {
			if (em) return ERROR_NONE;
			log_pkt6(LOG_OPT_DROP, p, "Insufficient payload length for transport header");
			return ERROR_DROP;
		}
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			log_pkt6(LOG_OPT_DROP, p, "Unsupported protocol for checksum offload");
			return ERROR_DROP;
		}
		if (p->data_proto == IPPROTO_UDPLITE && get_u16(p->data + 6) == 0) {
			if (em) return ERROR_NONE;
			log_pkt6(LOG_OPT_DROP, p, "Zero checksum in UDP-Lite header");
			return ERROR_DROP;
		}
		break;
	/* Other */
	default:
		if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
			log_pkt6(LOG_OPT_DROP, p, "Unsupported protocol for checksum offload");
			return ERROR_DROP;
		}
		return ERROR_NONE;
	}
	/* Adjust checksum (RFC 1624 incremental update) */
	uint32_t csum_off = (p->data_proto == IPPROTO_TCP) ? 16 : 6;
	uint16_t adj_ck = ones_add(get_u16(p->data + csum_off), convert_cksum(p->ip6, ip4));
	if ((p->data_proto == IPPROTO_UDP || p->data_proto == IPPROTO_UDPLITE) && adj_ck == 0)
		adj_ck = 0xffff;
	put_u16(p->data + csum_off, adj_ck);
	return ERROR_NONE;
}

static void hairpin_6to4to6(struct pkt *p, const struct in_addr *ip4_dest)
{
	struct ip4_data header;
	uint8_t stack_buf[2200];
	uint8_t *buf = stack_buf;
	const size_t headroom = 64;
	size_t total_len;
	struct pkt hpkt;

	if (sizeof(struct ip6) + p->data_len > gcfg.mtu) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_ICMP, p, "Packet Too Big");
		host_send_icmp6_error(2, 0, gcfg.mtu, p);
		return;
	}

	int ret = map_ip6_to_ip4(&header.ip4.src, &p->ip6->src, 1);
	if (ret == ERROR_REJECT) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_REJECT, p, "Failed to map src addr");
		host_send_icmp6_error(1, 5, 0, p);
		return;
	} else if (ret == ERROR_DROP) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_DROP, p, "Failed to map src addr");
		return;
	}
	header.ip4.dest = *ip4_dest;

	xlate_header_6to4(p, &header.ip4, p->data_len);
	/* Keep ttl == p->ip6->hop_limit here so xlate_4to6_data() decrements
	 * the final Hop Limit by 1 total per RFC 7757 §4.2. */
	if (xlate_payload_6to4(p, &header.ip4, 0) < 0) {
		stats_drop(p->data_len);
		return;
	}
	header.ip4.cksum = ip4_header_checksum(&header.ip4);

	total_len = headroom + sizeof(struct ip4) + p->data_len;
	if (total_len > sizeof(stack_buf)) {
		buf = malloc(total_len);
		if (!buf) {
			stats_drop(p->data_len);
			return;
		}
	}
	memcpy(buf + headroom, &header.ip4, sizeof(struct ip4));
	memcpy(buf + headroom + sizeof(struct ip4), p->data, p->data_len);

	memset(&hpkt, 0, sizeof(hpkt));
	hpkt.data = buf + headroom;
	hpkt.data_len = sizeof(struct ip4) + p->data_len;
	hpkt.tun_fd = p->tun_fd;
	if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) &&
	    (p->data_proto == IPPROTO_TCP || p->data_proto == IPPROTO_UDP)) {
		hpkt.has_vhdr = 1;
		hpkt.vhdr = p->vhdr;
		hpkt.vhdr.gso_type = VIRTIO_NET_HDR_GSO_NONE;
		hpkt.vhdr.csum_start = sizeof(struct ip4);
		hpkt.vhdr.csum_offset = p->data_proto == IPPROTO_UDP ? 6 : 16;
	}

	if (parse_ip4(&hpkt, 0) == 0)
		xlate_4to6_data(&hpkt);
	else
		stats_drop(p->data_len);

	if (buf != stack_buf)
		free(buf);
}

static void xlate_6to4_data(struct pkt *p)
{
	struct ip4_data header;
	int ret;
#ifndef __linux__
	struct iovec iov[2];
#endif

	ret = map_ip6_to_ip4(&header.ip4.dest, &p->ip6->dest, 0);
	if (ret == ERROR_DROP) {
		int hret = map_ip6_to_ip4_hairpin(&header.ip4.dest, &p->ip6->dest);
		if (hret == ERROR_NONE) {
			hairpin_6to4to6(p, &header.ip4.dest);
			return;
		}
		if (hret == ERROR_REJECT)
			ret = ERROR_REJECT;
	}
	if (ret == ERROR_REJECT) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_REJECT,p,"Failed to map dest addr");
		host_send_icmp6_error(1, 0, 0, p);
		return;
	}
	else if (ret == ERROR_DROP){
		/* Drop packet */
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_DROP,p,"Failed to map dest addr");
		return;
	}

	if (sizeof(struct ip6) + p->data_len > gcfg.mtu) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_ICMP,p,"Packet Too Big");
		host_send_icmp6_error(2, 0, gcfg.mtu, p);
		return;
	}

	ret = map_ip6_to_ip4(&header.ip4.src, &p->ip6->src, 1);
	if (ret == ERROR_REJECT) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_REJECT,p,"Failed to map src addr");
		host_send_icmp6_error(1, 5, 0, p);
		return;
	}
	else if (ret == ERROR_DROP){
		/* Drop packet */
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_DROP,p,"Failed to map src addr");
		return;
	}

	xlate_header_6to4(p, &header.ip4, p->data_len);
	--header.ip4.ttl;

	if (xlate_payload_6to4(p, &header.ip4,0) < 0) {
		stats_drop(p->data_len);
		return;
	}

	header.ip4.cksum = ip4_header_checksum(&header.ip4);

#ifdef __linux__
	uint8_t *out = p->data - sizeof(struct ip4);
	memcpy(out, &header.ip4, sizeof(struct ip4));
	if (p->has_vhdr && (p->vhdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) &&
			(p->data_proto == IPPROTO_TCP || p->data_proto == IPPROTO_UDP)) {
		struct virtio_net_hdr_raw out_vhdr = p->vhdr;
		out_vhdr.gso_type = VIRTIO_NET_HDR_GSO_NONE;
		out_vhdr.csum_start = sizeof(struct ip4);
		out_vhdr.csum_offset = p->data_proto == IPPROTO_UDP ? 6 : 16;
		tun_write_vnet_inplace(p->tun_fd, &out_vhdr, out, sizeof(struct ip4) + p->data_len);
	} else {
		tun_write_vnet_inplace(p->tun_fd, NULL, out, sizeof(struct ip4) + p->data_len);
	}
#else
	/* BSD TUNSIFHEAD requires the output address family before the IP header. */
	TUN_SET_PROTO(&header.pi, ETH_P_IP);
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
	iov[1].iov_base = p->data;
	iov[1].iov_len = p->data_len;

	tun_writev(p->tun_fd, iov, 2);
#endif
}

static int parse_ip6(struct pkt *p,int em)
{
	uint32_t hdr_len;
	uint8_t seg_left = 0;
	uint32_t seg_ptr = sizeof(struct ip6);

	/* Bounds check before any header field (or log_pkt6) is read. */
	if (p->data_len < sizeof(struct ip6))
		return ERROR_DROP;

	p->ip6 = (struct ip6 *)(p->data);

	if ((ntohl(p->ip6->ver_tc_fl) >> 28) != 6 ||
			validate_ip6_addr(&p->ip6->src) ||
			validate_ip6_addr(&p->ip6->dest)) {
		/* Do not log if the src or dest was multicast */
		if(p->ip6->src.s6_addr[0] == 0xff) return ERROR_DROP;
		if(p->ip6->dest.s6_addr[0] == 0xff) return ERROR_DROP;
		if(!em) log_pkt6(LOG_OPT_DROP,p,"Failed to parse IPv6 Header");
		return ERROR_DROP;
	}

	p->data_proto = p->ip6->next_header;
	p->next_hdr_offset = 6; /* Next Header field of the base header */
	p->data += sizeof(struct ip6);
	p->data_len -= sizeof(struct ip6);

	if (p->data_len > ntohs(p->ip6->payload_length))
		p->data_len = ntohs(p->ip6->payload_length);

	int ext_count = 0;
	while (p->data_proto == 0 || p->data_proto == 43 ||
			p->data_proto == 60) {
		if (++ext_count > 8 || p->data_len < 2) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Extension Header Invalid Length");
			return ERROR_DROP;
		}
		hdr_len = (p->data[1] + 1) * 8;
		if (p->data_len < hdr_len) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Extension Header Invalid Length");
			return ERROR_DROP;
		}
		/* If it's a routing header, extract segments left
		 * We will drop the packet, but need to finish parsing it first
		 */
		if(p->data_proto == 43) seg_left = p->data[3];
		if(!seg_left) seg_ptr += hdr_len;

		/* Extract next header from extension header */
		p->next_hdr_offset = (uint32_t)(p->data - (uint8_t *)p->ip6);
		p->data_proto = p->data[0];
		p->data += hdr_len;
		p->data_len -= hdr_len;
		p->header_len += hdr_len;
	}

	if (p->data_proto == 44) {
		if (p->ip6_frag || p->data_len < sizeof(struct ip6_frag)) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragment Header Invalid Length");
			return ERROR_DROP;
		}
		p->ip6_frag = (struct ip6_frag *)p->data;
		p->next_hdr_offset = (uint32_t)(p->data - (uint8_t *)p->ip6);
		p->data_proto = p->ip6_frag->next_header;
		p->data += sizeof(struct ip6_frag);
		p->data_len -= sizeof(struct ip6_frag);
		p->header_len += sizeof(struct ip6_frag);

		if (!em && (p->ip6_frag->offset_flags & htons(IP6_F_MF)) &&
				(p->data_len & 0x7)) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragment Misaligned");
			return ERROR_DROP;
		}

		if ((uint32_t)(ntohs(p->ip6_frag->offset_flags) & IP6_F_MASK) +
				p->data_len > 65535) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragment Reassembly exceeds max size");
			return ERROR_DROP;
		}
	}

	if (p->data_proto == 58) {
		if (!em && p->ip6_frag && (p->ip6_frag->offset_flags &
					htons(IP6_F_MASK | IP6_F_MF))) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragmented ICMP");
			return ERROR_DROP;
		}
		if (p->data_len < sizeof(struct icmp)) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"ICMP with insufficient header size");
			return ERROR_DROP;
		}
		p->icmp = (struct icmp *)(p->data);
	} else if(p->data_proto == 1) { /* ICMPv4, which is not valid to translate */
		if(!em) log_pkt6(LOG_OPT_DROP,p,"IPv6 with IPv4-only Proto");
		return ERROR_DROP;
	}

	/* IF we got a routing header with segments left
	 * kick back a Parameter Problem pointing to the seg field
	 */
	if(seg_left) {
		seg_ptr += 4;
		if(!em) {
			log_pkt6(LOG_OPT_REJECT,p,"Routing Header with Segments Left");
			host_send_icmp6_error(4, 0, seg_ptr, p);
		}
		return ERROR_DROP;
	}

	return ERROR_NONE;
}

/* RFC 6791: map untranslatable IPv6 ICMP error source to icmp-v4-pool if
 * configured, otherwise fall back to local_addr4. */
static struct in_addr rfc6791_icmp_src(const struct in6_addr *src6)
{
	if (gcfg.icmp_v4_pool_len <= 0)
		return gcfg.local_addr4;
	if (gcfg.icmp_v4_pool_len >= 32)
		return gcfg.icmp_v4_pool_addr;

	uint32_t h = 2166136261u;
	for (int i = 0; i < 16; i++) {
		h ^= src6->s6_addr[i];
		h *= 16777619u;
	}
	uint32_t host_mask = ~ntohl(gcfg.icmp_v4_pool_mask.s_addr);
	uint32_t host = (host_mask >= 3) ? (1u + (h % (host_mask - 1u))) : (h & host_mask);
	struct in_addr out;
	out.s_addr = htonl(ntohl(gcfg.icmp_v4_pool_addr.s_addr) | host);
	return out;
}

static void xlate_6to4_icmp_error(struct pkt *p)
{
	struct ip4_error header;
	struct iovec iov[4];
	struct pkt p_em;
	uint32_t mtu;
	uint16_t em_len;
	const uint8_t *ext_ptr = NULL;	/* RFC 4884 extension structure */
	uint32_t ext_len = 0;
	static const uint8_t zero_pad[128];

	memset(&p_em, 0, sizeof(p_em));
	p_em.data = p->data + sizeof(struct icmp);
	p_em.data_len = p->data_len - sizeof(struct icmp);

	if (p->icmp->type == 1 || p->icmp->type == 3) {
		em_len = (ntohl(p->icmp->word) >> 21) & 0x7f8;
		if (em_len) {
			if (p_em.data_len < em_len) {
				log_pkt6(LOG_OPT_DROP,p,"ICMP Length Too Short");
				stats_drop(p->data_len);
				return;
			}
			if (p_em.data_len > em_len) {
				ext_ptr = p_em.data + em_len;
				ext_len = p_em.data_len - em_len;
			}
			p_em.data_len = em_len;
		}
	}

	if (parse_ip6(&p_em,1) < 0) {
		log_pkt6(LOG_OPT_DROP,p,"ICMP Error Parsing Embedded Packet");
		stats_drop(p->data_len);
		return;
	}

	if (p_em.data_proto == 58 && p_em.icmp->type != 128) {
		log_pkt6(LOG_OPT_DROP,p,"ICMP Error with ICMP Error");
		stats_drop(p->data_len);
		return;
	}

	if (sizeof(struct ip4) * 2 + sizeof(struct icmp) + p_em.data_len > 576)
		p_em.data_len = 576 - sizeof(struct ip4) * 2 -
						sizeof(struct icmp);

	switch (p->icmp->type) {
	case 1: /* Destination Unreachable */
		header.icmp.type = 3; /* Destination Unreachable */
		header.icmp.word = 0;
		switch (p->icmp->code) {
		case 0: /* No route to destination */
		dummy();
		case 2: /* Beyond scope of source address */
		dummy();
		case 3: /* Address Unreachable */
			header.icmp.code = 1; /* Host Unreachable */
			break;
		case 1: /* Administratively prohibited */
		case 5: /* Source address failed ingress/egress policy (RFC 7915 §5.2) */
		case 6: /* Reject route to destination (RFC 7915 §5.2) */
			header.icmp.code = 10; /* Administratively prohibited */
			break;
		case 4: /* Port Unreachable */
			header.icmp.code = 3; /* Port Unreachable */
			break;
		default:
			stats_drop(p->data_len);
			return;
		}
		break;
	case 2: /* Packet Too Big */
		header.icmp.type = 3; /* Destination Unreachable */
		header.icmp.code = 4; /* Fragmentation needed */
		mtu = ntohl(p->icmp->word);
		if (mtu < 68 + MTU_ADJ) {
			log_pkt6(LOG_OPT_DROP,p,"MTU below minimum in Packet Too Big");
			stats_drop(p->data_len);
			return;
		}
		if (mtu > gcfg.mtu)
			mtu = gcfg.mtu;
		mtu -= MTU_ADJ;
		header.icmp.word = htonl(mtu);
		break;
	case 3: /* Time Exceeded */
		header.icmp.type = 11; /* Time Exceeded */
		header.icmp.code = p->icmp->code;
		header.icmp.word = 0;
		break;
	case 4: /* Parameter Problem */
		/* Erroneous Header Field Encountered */
		if (p->icmp->code == 0) {
			static const int32_t new_ptr_tbl[] = {0,1,-1,-1,2,2,9,8};
			uint32_t old_ptr = ntohl(p->icmp->word);
			int32_t new_ptr;
			if(old_ptr > 39) {
				log_pkt6(LOG_OPT_DROP,p,"Parameter Problem Invalid Pointer");
				stats_drop(p->data_len);
				return;
			} else if(old_ptr > 23) {
				new_ptr = 16;
			} else if(old_ptr > 7) {
				new_ptr = 12;
			} else {
				new_ptr = new_ptr_tbl[old_ptr];
			}
			if(new_ptr < 0) {
				log_pkt6(LOG_OPT_DROP,p,"Parameter Problem Not Translatable");
				stats_drop(p->data_len);
				return;
			}
			header.icmp.type = 12;
			header.icmp.code = 0;
			header.icmp.word = (htonl(new_ptr << 24));
			break;
		/* Unrecognized Next Header Type*/
		} else if (p->icmp->code == 1) {
			header.icmp.type = 3; /* Destination Unreachable */
			header.icmp.code = 2; /* Protocol Unreachable */
			header.icmp.word = 0;
			break;
		}
		log_pkt6(LOG_OPT_DROP,p,"Parameter Problem Unknown Code");
		stats_drop(p->data_len);
		return;
	default:
		log_pkt6(LOG_OPT_DROP,p,"ICMP Unknown Type");
		stats_drop(p->data_len);
		return;
	}

	if (map_ip6_to_ip4(&header.ip4_em.src, &p_em.ip6->src, 0) ||
			map_ip6_to_ip4(&header.ip4_em.dest,
						&p_em.ip6->dest, 0)) {
		log_pkt6(LOG_OPT_DROP,p,"Failed to map em src or dest");
		stats_drop(p->data_len);
		return;
	}
	{
		/* Clamp: a lying inner payload_length must neither underflow nor
		 * overflow the 16-bit IPv4 total length. */
		uint32_t raw_em_plen = ntohs(p_em.ip6->payload_length);
		uint32_t em_l4_len = raw_em_plen >= p_em.header_len ?
				raw_em_plen - p_em.header_len : p_em.data_len;
		if (sizeof(struct ip4) + em_l4_len > UINT16_MAX)
			em_l4_len = UINT16_MAX - sizeof(struct ip4);
		xlate_header_6to4(&p_em, &header.ip4_em, (int)em_l4_len);
	}

	if(xlate_payload_6to4(&p_em, &header.ip4_em,1) < 0) {
		log_pkt6(LOG_OPT_DROP,p,"Failed to translate em payload");
		stats_drop(p->data_len);
		return;
	}

	header.ip4_em.cksum =
		ip_checksum(&header.ip4_em, sizeof(header.ip4_em));

	//As this is an ICMP error packet, we will not further
	//send errors, so treat return of REJECT = DROP
	if (map_ip6_to_ip4(&header.ip4.src, &p->ip6->src, 0)) {
		log_pkt6(LOG_OPT_ICMP,p,"Need to rely on fake source");
		header.ip4.src = rfc6791_icmp_src(&p->ip6->src);
	}

	if (map_ip6_to_ip4(&header.ip4.dest, &p->ip6->dest, 0)) {
		log_pkt6(LOG_OPT_DROP,p,"Failed to map dest");
		stats_drop(p->data_len);
		return;
	}

	/* RFC 4884 / RFC 7915 5.2: keep the extension structure.  ICMPv4
	 * pads the original datagram to a multiple of 4 octets and at least
	 * 128; Length counts 4-octet units in bits 16..23 of the word. */
	uint32_t pad_len = 0;
	if (ext_len >= 4 && (header.icmp.type == 3 || header.icmp.type == 11)) {
		uint32_t orig_v4 = (uint32_t)(sizeof(header.ip4_em) + p_em.data_len);
		uint32_t target = orig_v4 < 128 ? 128 : ((orig_v4 + 3u) & ~3u);
		if (target / 4 <= 255 &&
		    sizeof(header.ip4) + sizeof(header.icmp) + target + ext_len <= 576) {
			pad_len = target - orig_v4;
			header.icmp.word = htonl((target / 4) << 16);
		} else {
			ext_len = 0;
		}
	} else {
		ext_len = 0;
	}

	xlate_header_6to4(p, &header.ip4, sizeof(header.icmp) +
				sizeof(header.ip4_em) + p_em.data_len + pad_len + ext_len);
	--header.ip4.ttl;

	header.ip4.cksum = ip4_header_checksum(&header.ip4);

	/* Zero padding adds nothing; the padded original is 4-aligned so the
	 * extension sum is independent of data_len parity. */
	uint16_t em_sum = ip_checksum(p_em.data, p_em.data_len);
	if (ext_len)
		em_sum = ones_add(em_sum, ip_checksum((void *)ext_ptr, ext_len));

	header.icmp.cksum = 0;
	header.icmp.cksum = ones_add(ip_checksum(&header.icmp,
							sizeof(header.icmp) +
							sizeof(header.ip4_em)),
				em_sum);

	TUN_SET_PROTO(&header.pi, ETH_P_IP);

#ifdef __linux__
	iov[0].iov_base = &header.ip4;
	iov[0].iov_len = sizeof(header.ip4) + sizeof(header.icmp) + sizeof(header.ip4_em);
#else
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
#endif
	iov[1].iov_base = p_em.data;
	iov[1].iov_len = p_em.data_len;
	int iovcnt = 2;
	if (pad_len) {
		iov[iovcnt].iov_base = (void *)zero_pad;
		iov[iovcnt++].iov_len = pad_len;
	}
	if (ext_len) {
		iov[iovcnt].iov_base = (void *)ext_ptr;
		iov[iovcnt++].iov_len = ext_len;
	}

	tun_writev(p->tun_fd, iov, iovcnt);
}

void handle_ip6(struct pkt *p)
{
	if (p->has_vhdr && (p->vhdr.gso_type & ~VIRTIO_NET_HDR_GSO_ECN) != VIRTIO_NET_HDR_GSO_NONE) {
		p->gso_sent_payload = 0;
		p->gso_unsent_segments = 0;
		if (gcfg.tun_offload_effective != TUN_OFFLOAD_OFF) {
			uint8_t gtype = p->vhdr.gso_type & ~VIRTIO_NET_HDR_GSO_ECN;
			if (gtype == VIRTIO_NET_HDR_GSO_TCPV6) {
				if (gso_translate_tcp_6to4(p) == 0)
					return;
			} else if (gtype == VIRTIO_NET_HDR_GSO_UDP_L4) {
				if (gso_translate_udp_6to4(p) == 0)
					return;
			}
		}
		/* A rejected or partially emitted GSO aggregate is never a plain packet;
		 * count only the payload that was not already sent. */
		stats_drop(p->data_len - (p->gso_sent_payload < p->data_len ? p->gso_sent_payload : p->data_len));
		stats_gso_drop_segments(gso_unsent_estimate(p));
		return;
	}

	if (unlikely(parse_ip6(p,0))) {
		stats_drop(p->data_len);
		return;
	}
	if (unlikely(p->ip6->hop_limit == 0 ||
			p->header_len + p->data_len !=
				ntohs(p->ip6->payload_length))) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_DROP,p,"Insufficient Length");
		return;
	}

	if (unlikely(p->icmp && ones_add(ip_checksum(p->data, p->data_len),
				ip6_checksum(p->ip6, p->data_len, 58)))) {
		stats_drop(p->data_len);
		log_pkt6(LOG_OPT_DROP,p,"ICMP Invalid Checksum");
		return;
	}

	if (unlikely(IN6_ARE_ADDR_EQUAL(&p->ip6->dest, &gcfg.local_addr6))) {
		if (p->data_proto == 58)
			host_handle_icmp6(p);
		else {
			stats_drop(p->data_len);
			log_pkt6(LOG_OPT_SELF | LOG_OPT_REJECT,p,"Unknown protocol to self");
			host_send_icmp6_error(4, 1, p->next_hdr_offset, p);
		}
	} else {
		if (unlikely(p->ip6->hop_limit == 1)) {
			stats_drop(p->data_len);
			log_pkt6(LOG_OPT_ICMP,p,"Time Exceeded");
			host_send_icmp6_error(3, 0, 0, p);
			return;
		}

		if (likely(p->data_proto != 58 || p->icmp->type == 128 ||
				p->icmp->type == 129))
			xlate_6to4_data(p);
		else
			xlate_6to4_icmp_error(p);
	}
}
