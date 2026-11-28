/*
 *  unit_pref64.c -- Unit tests for pref64-discover RFC 7050 extraction
 *
 *  Copyright (C) 2026 Anton Grizli / TAYGA Contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "../../src/helpers/pref64_ra.h"
#include "../../src/helpers/dns64_serve.h"
#include "../../src/helpers/ra_supervisor.h"
#include "../../src/helpers/tun_probe.h"

#if defined(__linux__) || defined(__FreeBSD__)
extern void publish_active_prefix(const char *dir, const struct in6_addr *prefix, int plen);
extern void retract_active_prefix(const char *dir);
extern void remove_stale_snapshots(const char *config);
#endif
#ifdef __linux__
extern uint16_t inet_cksum(const void *buf, size_t len, uint32_t init_sum);
extern uint16_t icmp6_cksum(const uint8_t src6[16], const uint8_t dst6[16],
                            const uint8_t *icmp, size_t icmp_len);
#endif

extern int parse_ra_pref64_option(const uint8_t *ra, size_t ra_len, struct in6_addr *out_prefix,
                                  int *out_plen, uint32_t *out_lifetime_sec);
extern size_t lookup_hosts_v4(const char *hosts_path, const char *qname,
                              uint8_t v4_list[][4], size_t max_v4);
extern int extract_pref64(const struct in6_addr *in, struct in6_addr *out, int *prefix_len);
extern size_t build_dns64_reply(const uint8_t *req, size_t qsec_len,
                                const struct in6_addr *prefix, int prefix_len,
                                uint16_t rtype, const uint8_t v4_list[][4], size_t count,
                                uint8_t rcode, uint32_t ttl, uint8_t *resp, size_t resp_sz);

static void test_case(const char *in_str, const char *expected_pref, int expected_len)
{
    struct in6_addr in, out;
    int plen = 0;
    if (inet_pton(AF_INET6, in_str, &in) != 1) {
        fprintf(stderr, "FAIL: inet_pton failed for %s\n", in_str);
        exit(1);
    }
    int res = extract_pref64(&in, &out, &plen);
    if (expected_len < 0) {
        if (res >= 0) {
            fprintf(stderr, "FAIL: %s expected to fail but got len %d\n", in_str, plen);
            exit(1);
        }
        printf("PASS (negative): %s -> rejected\n", in_str);
        return;
    }

    if (res < 0 || plen != expected_len) {
        fprintf(stderr, "FAIL: %s expected len %d, got %d (ret=%d)\n", in_str, expected_len, plen, res);
        exit(1);
    }
    char out_str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &out, out_str, sizeof(out_str));
    if (strcmp(out_str, expected_pref) != 0) {
        fprintf(stderr, "FAIL: %s expected prefix %s, got %s\n", in_str, expected_pref, out_str);
        exit(1);
    }
    printf("PASS: %s -> %s/%d\n", in_str, out_str, plen);
}

/* Build an RA (16-byte header) followed by one PREF64 option. */
static size_t build_ra(uint8_t *ra, unsigned lifetime_units, unsigned plc, const char *prefix96)
{
    memset(ra, 0, 64);
    ra[0] = 134;
    ra[16] = 38; ra[17] = 2;
    uint16_t v = (uint16_t)((lifetime_units << 3) | plc);
    ra[18] = (uint8_t)(v >> 8); ra[19] = (uint8_t)v;
    struct in6_addr a;
    assert(inet_pton(AF_INET6, prefix96, &a) == 1);
    memcpy(ra + 20, a.s6_addr, 12);
    return 32;
}

extern int parse_ra_pref64_update(const uint8_t *, size_t, struct in6_addr *,
                                  int *, uint32_t *, const struct in6_addr *, int);
static void test_ra_updates(void)
{
    uint8_t ra[64], other[64];
    struct in6_addr active, out;
    int plen;
    uint32_t life;
    assert(inet_pton(AF_INET6, "64:ff9b::", &active) == 1);
    build_ra(ra, 1, 0, "64:ff9b::");
    build_ra(other, 500, 0, "2001:db8:aaaa::");
    memcpy(ra + 32, other + 16, 16);
    assert(parse_ra_pref64_update(ra, 48, &out, &plen, &life, &active, 96) == 0);
    assert(life == 8 && !memcmp(&out, &active, sizeof(out)));
    /* A withdrawal of the active prefix selects a live alternative. */
    ra[18] = ra[19] = 0;
    assert(parse_ra_pref64_update(ra, 48, &out, &plen, &life, &active, 96) == 0);
    assert(life == 4000 && memcmp(&out, &active, sizeof(out)));
    assert(parse_ra_pref64_update(ra, 32, &out, &plen, &life, &active, 96) == 0);
    assert(life == 0 && !memcmp(&out, &active, sizeof(out)));
    build_ra(ra, 0, 0, "2001:db8:aaaa::");
    assert(parse_ra_pref64_update(ra, 32, &out, &plen, &life, &active, 96) != 0);
    assert(parse_ra_pref64_option(ra, 32, &out, &plen, &life) != 0);
}

static void test_ra(void)
{
    static const int plen[6] = {96, 64, 56, 48, 40, 32};
    uint8_t ra[64];
    struct in6_addr out;
    int pl;
    uint32_t life = 0;
    for (unsigned plc = 0; plc < 6; plc++) {
        size_t n = build_ra(ra, 100, plc, "2001:db8:1:2:3:4:ffff:ffff");
        assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) == 0);
        assert(pl == plen[plc] && life == 800);
        for (int i = pl / 8; i < 16; i++)
            assert(out.s6_addr[i] == 0);	/* bits beyond plen cleared */
    }
    size_t n = build_ra(ra, 100, 0, "64:ff9b::");
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) == 0 && pl == 96);
    n = build_ra(ra, 100, 6, "64:ff9b::");		/* reserved PLC */
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) != 0);
    n = build_ra(ra, 100, 7, "64:ff9b::");
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) != 0);
    n = build_ra(ra, 0, 0, "64:ff9b::");		/* lifetime 0 = deprecated */
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) != 0);
    n = build_ra(ra, 100, 0, "ff02::");		/* multicast prefix */
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) != 0);
    n = build_ra(ra, 100, 0, "64:ff9b::");
    assert(parse_ra_pref64_option(ra, n - 8, &out, &pl, &life) != 0);	/* truncated */
    ra[17] = 0;					/* zero-length option */
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) != 0);
    ra[17] = 2; ra[0] = 133;			/* not an RA */
    assert(parse_ra_pref64_option(ra, n, &out, &pl, &life) != 0);
    assert(parse_ra_pref64_option(ra, 15, &out, &pl, &life) != 0);
    /* Two options: the longer lifetime wins. */
    uint8_t two[80];
    memset(two, 0, sizeof(two));
    two[0] = 134;
    for (int k = 0; k < 2; k++) {
        uint8_t *o = two + 16 + 16 * k;
        o[0] = 38; o[1] = 2;
        uint16_t v = (uint16_t)(((k ? 500 : 100) << 3));
        o[2] = (uint8_t)(v >> 8); o[3] = (uint8_t)v;
        struct in6_addr a;
        inet_pton(AF_INET6, k ? "2001:db8:aaaa::" : "64:ff9b::", &a);
        memcpy(o + 4, a.s6_addr, 12);
    }
    assert(parse_ra_pref64_option(two, 48, &out, &pl, &life) == 0 && life == 4000);
    printf("PASS: RFC 8781 PREF64 RA option parsing\n");
}

/* SEC-002: hosts-file override must ignore symlinks, FIFOs and unsafe modes. */
static void test_hosts_file(void)
{
    char dir[] = "/tmp/pref64-hosts-XXXXXX";
    assert(mkdtemp(dir));
    char path[256], link[256], fifo[256], wr[256];
    uint8_t v4[8][4];
    snprintf(path, sizeof(path), "%s/hosts", dir);
    snprintf(link, sizeof(link), "%s/link", dir);
    snprintf(fifo, sizeof(fifo), "%s/fifo", dir);
    snprintf(wr, sizeof(wr), "%s/writable", dir);

    FILE *f = fopen(path, "w"); assert(f);
    fputs("# comment\n10.0.3.2 v4gw.example v4gw.example.lan\nbad line\n", f);
    fclose(f);
    assert(chmod(path, 0644) == 0);
    assert(lookup_hosts_v4(path, "V4GW.example", v4, 8) == 1);		/* case-insensitive */
    assert(v4[0][0] == 10 && v4[0][3] == 2);
    assert(lookup_hosts_v4(path, "other.example", v4, 8) == 0);
    assert(lookup_hosts_v4(NULL, "v4gw.example", v4, 8) == 0);		/* no implicit file */
    assert(lookup_hosts_v4("/nonexistent/hosts", "v4gw.example", v4, 8) == 0);

    assert(symlink(path, link) == 0);
    assert(lookup_hosts_v4(link, "v4gw.example", v4, 8) == 0);		/* symlink refused */

    assert(mkfifo(fifo, 0600) == 0);
    assert(lookup_hosts_v4(fifo, "v4gw.example", v4, 8) == 0);		/* FIFO must not block */

    f = fopen(wr, "w"); assert(f);
    fputs("10.9.9.9 v4gw.example\n", f); fclose(f);
    assert(chmod(wr, 0666) == 0);
    assert(lookup_hosts_v4(wr, "v4gw.example", v4, 8) == 0);		/* world-writable refused */

    unlink(path); unlink(link); unlink(fifo); unlink(wr); rmdir(dir);
    printf("PASS: hosts-file override refuses symlink, FIFO and writable files\n");
}

static struct in6_addr A6(const char *text)
{
    struct in6_addr a;
    assert(inet_pton(AF_INET6, text, &a) == 1);
    return a;
}

static int picked(const struct ra_table *t, const struct in6_addr *active, int alen,
                  time_t now, const char *want, time_t *deadline)
{
    struct in6_addr out, expect = A6(want);
    int plen;
    if (ra_table_pick(t, active, alen, now, &out, &plen, deadline, NULL))
        return 0;
    return plen == 96 && !memcmp(&out, &expect, sizeof(out));
}

static void test_ra_all(void)
{
    uint8_t ra[64], other[64];
    struct ra_option o[RA_MAX_OPTIONS];
    build_ra(ra, 1, 0, "64:ff9b::");
    build_ra(other, 500, 0, "2001:db8:aaaa::");
    memcpy(ra + 32, other + 16, 16);
    assert(parse_ra_pref64_all(ra, 48, o, RA_MAX_OPTIONS) == 2);
    assert(o[0].life == 8 && o[0].plen == 96 && o[1].life == 4000);
    ra[18] = ra[19] = 0;	/* withdrawal stays in the list */
    assert(parse_ra_pref64_all(ra, 48, o, RA_MAX_OPTIONS) == 2 && o[0].life == 0);
    ra[17] = 0;		/* zero-length option: discard the RA */
    assert(parse_ra_pref64_all(ra, 48, o, RA_MAX_OPTIONS) < 0);
    build_ra(ra, 1, 6, "64:ff9b::");	/* reserved PLC */
    assert(parse_ra_pref64_all(ra, 32, o, RA_MAX_OPTIONS) == 0);
    printf("PASS: all PREF64 options of an RA are parsed\n");
}

static void test_ra_table(void)
{
    struct ra_table t;
    struct in6_addr r1 = A6("fe80::1"), r2 = A6("fe80::2");
    struct in6_addr a = A6("2001:db8:1::"), b = A6("2001:db8:2::");
    struct ra_option oa = { .prefix = a, .plen = 96, .life = 100 };
    struct ra_option ob = { .prefix = b, .plen = 96, .life = 200 };
    time_t deadline = 0;

    ra_table_init(&t);
    ra_table_apply(&t, &r1, &oa, 1, 1000);
    assert(picked(&t, NULL, 0, 1000, "2001:db8:1::", &deadline) && deadline == 1100);

    /* A second router with another prefix must not take over, however often it speaks. */
    for (int i = 0; i < 10; i++) {
        ra_table_apply(&t, &r2, &ob, 1, 1001 + i);
        ra_table_apply(&t, &r1, &oa, 1, 1001 + i);
        assert(picked(&t, &a, 96, 1001 + i, "2001:db8:1::", NULL));
    }
    /* Both advertise a: it stays valid while either one does. */
    struct ra_option oa2 = { .prefix = a, .plen = 96, .life = 300 };
    ra_table_apply(&t, &r2, &oa2, 1, 1020);
    struct ra_option wa = { .prefix = a, .plen = 96, .life = 0 };
    ra_table_apply(&t, &r1, &wa, 1, 1021);		/* one withdrawal */
    assert(picked(&t, &a, 96, 1021, "2001:db8:1::", &deadline) && deadline == 1320);
    ra_table_expire(&t, 1321);
    assert(ra_table_pick(&t, &a, 96, 1321, &(struct in6_addr){0}, &(int){0}, NULL, NULL) != 0);

    /* One router renumbering without lifetime 0 for the old prefix. */
    ra_table_init(&t);
    ra_table_apply(&t, &r1, &oa, 1, 2000);
    ra_table_apply(&t, &r1, &ob, 1, 2010);
    assert(picked(&t, &a, 96, 2010, "2001:db8:2::", NULL));

    /* A withdrawal from an unrelated router does not remove the active prefix. */
    ra_table_init(&t);
    ra_table_apply(&t, &r1, &oa, 1, 3000);
    ra_table_apply(&t, &r2, &wa, 1, 3001);
    assert(picked(&t, &a, 96, 3001, "2001:db8:1::", NULL));
    ra_table_apply(&t, &r1, &wa, 1, 3002);		/* its own withdrawal does */
    assert(ra_table_pick(&t, &a, 96, 3002, &(struct in6_addr){0}, &(int){0}, NULL, NULL) != 0);

    /* Alternative takes over on withdrawal of the active prefix. */
    ra_table_init(&t);
    ra_table_apply(&t, &r1, &oa, 1, 4000);
    ra_table_apply(&t, &r2, &ob, 1, 4000);
    ra_table_apply(&t, &r1, &wa, 1, 4001);
    assert(picked(&t, &a, 96, 4001, "2001:db8:2::", NULL));

    /* A provisional prefix is dropped by the first real advertisement. */
    ra_table_init(&t);
    ra_table_add_provisional(&t, &a, 96, 50, 5000);
    assert(picked(&t, NULL, 0, 5001, "2001:db8:1::", NULL));
    ra_table_apply(&t, &r1, &ob, 1, 5002);
    assert(picked(&t, &a, 96, 5002, "2001:db8:2::", NULL));

    /* More candidates than slots: the soonest-expiring one is evicted, never a crash. */
    ra_table_init(&t);
    for (int i = 0; i < RA_CANDIDATES + 3; i++) {
        struct in6_addr r = A6("fe80::100");
        struct ra_option o = { .prefix = A6("2001:db8:3::"), .plen = 96, .life = 100 + (uint32_t)i };
        r.s6_addr[15] = (uint8_t)i;
        ra_table_apply(&t, &r, &o, 1, 6000);
    }
    assert(picked(&t, NULL, 0, 6000, "2001:db8:3::", &deadline) && deadline == 6000 + 100 + RA_CANDIDATES + 2);

    /* SEC-02: prefix validation rejects non-/96 WKP & reserved 00xx::, allows RFC 8215. */
    {
        struct in6_addr wkp = A6("64:ff9b::"), rfc8215 = A6("64:ff9b:1::"), res00 = A6("10::");
        assert(is_valid_pref64_prefix(&wkp, 96));
        assert(!is_valid_pref64_prefix(&wkp, 64));
        assert(!is_valid_pref64_prefix(&wkp, 48));
        assert(is_valid_pref64_prefix(&rfc8215, 48));
        assert(!is_valid_pref64_prefix(&res00, 96));
    }

    /* SEC-02: active prefix is never evicted by a flood of longer-lived rogue RAs. */
    ra_table_init(&t);
    struct ra_option short_active = { .prefix = a, .plen = 96, .life = 60 };
    ra_table_apply(&t, &r1, &short_active, 1, 7000);
    ra_table_set_active(&t, &a, 96);
    for (int i = 1; i <= RA_CANDIDATES + 6; i++) {
        struct in6_addr rogue = A6("fe80::200");
        struct in6_addr rp = A6("2001:db8:f000::");
        rogue.s6_addr[15] = (uint8_t)i;
        rp.s6_addr[11] = (uint8_t)i;
        struct ra_option ro = { .prefix = rp, .plen = 96, .life = 65528 };
        ra_table_apply(&t, &rogue, &ro, 1, 7001);
    }
    assert(picked(&t, &a, 96, 7001, "2001:db8:1::", NULL));
    ra_table_set_active(&t, NULL, 0);
    printf("PASS: PREF64 candidate table keeps the active prefix until it is gone\n");
}


int main(void)
{
    printf("Running unit_pref64 tests...\n");
    test_ra();
    test_ra_updates();
    test_ra_all();
    test_ra_table();
    test_hosts_file();

    /* /96 with 64:ff9b:: and Telekom/ISP-style */
    test_case("64:ff9b::192.0.0.170", "64:ff9b::", 96);
    test_case("64:ff9b::192.0.0.171", "64:ff9b::", 96);
    test_case("2001:db8:1:2::c000:aa", "2001:db8:1:2::", 96);
    test_case("2001:db8:1:2::c000:ab", "2001:db8:1:2::", 96);

    /* /64: prefix bytes 0..7, b[8]=u=0, b[9..12]=v4, b[13..15]=0 */
    test_case("2001:db8:1:2:c0:0:aa00:0", "2001:db8:1:2::", 64);

    /* /56: prefix bytes 0..6, b[7]=v4[0], b[8]=u=0, b[9..11]=v4[1..3], b[12..15]=0 */
    test_case("2001:db8:1:2c0:0:aa::", "2001:db8:1:200::", 56);

    /* /48: prefix bytes 0..5, b[6..7]=v4[0..1], b[8]=u=0, b[9..10]=v4[2..3], b[11..15]=0 */
    test_case("2001:db8:1:c000:0:aa00::", "2001:db8:1::", 48);

    /* /40: prefix bytes 0..4, b[5..7]=v4[0..2], b[8]=u=0, b[9]=v4[3], b[10..15]=0 */
    test_case("2001:db8:1c0:0:aa::", "2001:db8:100::", 40);

    /* /32: prefix bytes 0..3, b[4..7]=v4[0..3], b[8]=u=0, b[9..15]=0 */
    test_case("2001:db8:c000:aa::", "2001:db8::", 32);

    test_case("0:0:c000:aa::", NULL, -1); /* zero /32 */
    test_case("0:0:c0:0:aa::", NULL, -1); /* zero /40 */
    test_case("::c000:0:aa00:0:0", NULL, -1); /* zero /48 */
    test_case("::c0:0:aa:0:0", NULL, -1); /* zero /56 */
    test_case("::c0:0:aa00:0", NULL, -1); /* zero /64 */
    test_case("::192.0.0.170", NULL, -1);
    test_case("::ffff:192.0.0.170", NULL, -1);
    test_case("fe80::192.0.0.170", NULL, -1);
    test_case("ff02::192.0.0.170", NULL, -1);

    /* Negative cases: normal non-NAT64 IPv6 addresses */
    test_case("2001:db8::1", NULL, -1);
    test_case("fe80::1", NULL, -1);
    test_case("::1", NULL, -1);
    test_case("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", NULL, -1);

    printf("Running parse_dns_response unit tests...\n");

    extern int parse_dns_response(const uint8_t *resp, size_t rlen, uint16_t expected_id,
                                  const char *expected_domain, struct in6_addr *out, int *prefix_len);

    uint8_t pkt[256];
    memset(pkt, 0, sizeof(pkt));

    /* Build valid response: ID=0x1234, flags=0x8180 (QR=1, RD=1, RA=1, RCODE=0), QD=1, AN=1 */
    pkt[0] = 0x12; pkt[1] = 0x34;
    pkt[2] = 0x81; pkt[3] = 0x80;
    pkt[4] = 0x00; pkt[5] = 0x01; /* QDCOUNT = 1 */
    pkt[6] = 0x00; pkt[7] = 0x01; /* ANCOUNT = 1 */

    /* QNAME: \x08ipv4only\x04arpa\x00 */
    size_t p = 12;
    pkt[p++] = 8;
    memcpy(&pkt[p], "ipv4only", 8); p += 8;
    pkt[p++] = 4;
    memcpy(&pkt[p], "arpa", 4); p += 4;
    pkt[p++] = 0;

    /* QTYPE=AAAA (28), QCLASS=IN (1) */
    pkt[p++] = 0x00; pkt[p++] = 0x1c;
    pkt[p++] = 0x00; pkt[p++] = 0x01;

    /* Answer: pointer 0xc00c */
    pkt[p++] = 0xc0; pkt[p++] = 0x0c;
    /* TYPE=AAAA (28), CLASS=IN (1), TTL=60 */
    pkt[p++] = 0x00; pkt[p++] = 0x1c;
    pkt[p++] = 0x00; pkt[p++] = 0x01;
    pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x3c;
    /* RDLENGTH=16 */
    pkt[p++] = 0x00; pkt[p++] = 0x10;

    /* RDATA: 64:ff9b::192.0.0.170 */
    struct in6_addr wka_ip;
    inet_pton(AF_INET6, "64:ff9b::192.0.0.170", &wka_ip);
    memcpy(&pkt[p], &wka_ip.s6_addr, 16);
    p += 16;
    size_t valid_len = p;

    struct in6_addr out_p;
    int plen_p = 0;

    /* Test 1: Valid response */
    int ret = parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == 0);
    assert(plen_p == 96);
    char out_buf[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &out_p, out_buf, sizeof(out_buf));
    assert(strcmp(out_buf, "64:ff9b::") == 0);
    printf("PASS: parse_dns_response valid packet -> %s/%d\n", out_buf, plen_p);

    /* Test 2: Mismatched transaction ID */
    ret = parse_dns_response(pkt, valid_len, 0x9999, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -1);
    printf("PASS: parse_dns_response ID mismatch rejected\n");

    /* Test 3: QR=0 (query, not response) */
    pkt[2] &= ~0x80;
    ret = parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -1);
    pkt[2] |= 0x80;
    printf("PASS: parse_dns_response QR=0 rejected\n");

    /* Test 4: TC=1 (truncated) */
    pkt[2] |= 0x02;
    ret = parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -2);
    pkt[2] &= ~0x02;
    printf("PASS: parse_dns_response TC=1 rejected\n");

    /* Test 5: RCODE=3 (NXDOMAIN) */
    pkt[3] = (pkt[3] & 0xF0) | 0x03;
    ret = parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -1);
    pkt[3] = (pkt[3] & 0xF0) | 0x00;
    printf("PASS: parse_dns_response NXDOMAIN rejected\n");

    /* Test 6: QNAME mismatch */
    ret = parse_dns_response(pkt, valid_len, 0x1234, "otherdomain.com", &out_p, &plen_p);
    assert(ret == -1);
    printf("PASS: parse_dns_response QNAME mismatch rejected\n");

    /* Test 7: QTYPE mismatch */
    pkt[28] = 0x01; /* QTYPE = A (1) instead of AAAA (28) */
    ret = parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -1);
    pkt[28] = 0x1c; /* Restore QTYPE = AAAA */
    printf("PASS: parse_dns_response QTYPE mismatch rejected\n");

    /* Test 8: Truncated packet buffer */
    ret = parse_dns_response(pkt, 20, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -1);
    printf("PASS: parse_dns_response truncated length rejected\n");

    /* Test 9: Invalid AAAA rdlen (e.g. 4 bytes instead of 16) */
    pkt[42] = 0x04; /* rdlen = 4 */
    ret = parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p);
    assert(ret == -1);
    pkt[42] = 0x10; /* Restore rdlen = 16 */
    printf("PASS: parse_dns_response invalid rdlen rejected\n");

    /* Malformed answer names and unrelated records preceding the AAAA. */
    pkt[31] = 0xc0;
    assert(parse_dns_response(pkt, 32, 0x1234, "ipv4only.arpa", &out_p, &plen_p) == -1);
    pkt[31] = 0x40;
    assert(parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p) == -1);
    pkt[31] = 0x80;
    assert(parse_dns_response(pkt, valid_len, 0x1234, "ipv4only.arpa", &out_p, &plen_p) == -1);
    pkt[31] = 0xc0;
    memmove(pkt + 31 + 76, pkt + 31, valid_len - 31);
    memset(pkt + 31, 0, 76);
    pkt[31] = 0xc0; pkt[32] = 0x0c;
    pkt[34] = 46; pkt[36] = 1; pkt[42] = 64;
    pkt[7] = 2;
    assert(parse_dns_response(pkt, valid_len + 76, 0x1234, "ipv4only.arpa", &out_p, &plen_p) == 0);
    pkt[34] = 5; /* CNAME */
    assert(parse_dns_response(pkt, valid_len + 76, 0x1234, "ipv4only.arpa", &out_p, &plen_p) == 0);

    /* synthesize_pref64 across all RFC 6052 prefix lengths */
    {
        const struct { int plen; const char *pref; const char *exp; } syn[] = {
            { 96, "64:ff9b::", "64:ff9b::c000:201" },
            { 64, "2001:db8:1:2::", "2001:db8:1:2:c0:2:100:0" },
            { 56, "2001:db8:1:200::", "2001:db8:1:2c0:0:201::" },
            { 48, "2001:db8:1::", "2001:db8:1:c000:2:100::" },
            { 40, "2001:db8:100::", "2001:db8:1c0:2:1::" },
            { 32, "2001:db8::", "2001:db8:c000:201::" },
        };
        const uint8_t ip4[4] = { 192, 0, 2, 1 };
        for (size_t i = 0; i < sizeof(syn) / sizeof(syn[0]); i++) {
            struct in6_addr p6, out6, exp6;
            assert(inet_pton(AF_INET6, syn[i].pref, &p6) == 1);
            assert(inet_pton(AF_INET6, syn[i].exp, &exp6) == 1);
            assert(synthesize_pref64(&p6, syn[i].plen, ip4, &out6) == 0);
            assert(memcmp(&out6, &exp6, 16) == 0);
        }
        struct in6_addr p6, out6;
        assert(inet_pton(AF_INET6, "64:ff9b::", &p6) == 1);
        assert(synthesize_pref64(&p6, 44, ip4, &out6) == -1);
        printf("PASS: synthesize_pref64 across RFC 6052 lengths\n");
    }

    /* RFC 6147 §5.1: build_dns64_reply sets TC=1 when answers truncate resp_sz */
    {
        uint8_t req[32];
        memset(req, 0, sizeof(req));
        req[0] = 0xab; req[1] = 0xcd; req[2] = 0x01; /* RD=1 */
        req[5] = 1; /* QDCOUNT=1 */
        /* QNAME: \x01a\x00 + QTYPE=28 + QCLASS=1 => 7 bytes */
        req[12] = 1; req[13] = 'a'; req[14] = 0;
        req[15] = 0; req[16] = 28; req[17] = 0; req[18] = 1;
        struct in6_addr p6;
        assert(inet_pton(AF_INET6, "64:ff9b::", &p6) == 1);
        const uint8_t v4s[2][4] = { {192, 0, 2, 1}, {192, 0, 2, 2} };
        /* 12 + 7 = 19 header+question; one AAAA answer = 28 bytes (total 47); two = 75 */
        uint8_t small_resp[50];
        size_t rlen = build_dns64_reply(req, 7, &p6, 96, 28, v4s, 2, 0, 60,
                                        small_resp, sizeof(small_resp));
        assert(rlen == 47);
        assert((small_resp[2] & 0x02) != 0); /* TC=1 */
        assert(small_resp[7] == 1);          /* ANCOUNT=1 */
        uint8_t full_resp[128];
        rlen = build_dns64_reply(req, 7, &p6, 96, 28, v4s, 2, 0, 60,
                                 full_resp, sizeof(full_resp));
        assert(rlen == 75);
        assert((full_resp[2] & 0x02) == 0);  /* TC=0 */
        assert(full_resp[7] == 2);           /* ANCOUNT=2 */
        printf("PASS: build_dns64_reply sets TC=1 on truncation (RFC 6147 §5.1)\n");
    }

#if defined(__linux__) || defined(__FreeBSD__)
    /* ra_supervisor helper unit tests */
    {
        char tmpl[] = "/tmp/tayga_unit_ra_XXXXXX";
        char *dir = mkdtemp(tmpl);
        assert(dir != NULL);

        struct in6_addr p6;
        assert(inet_pton(AF_INET6, "64:ff9b::", &p6) == 1);
        publish_active_prefix(dir, &p6, 96);

        char apath[1024];
        snprintf(apath, sizeof(apath), "%s/active-prefix", dir);
        FILE *af = fopen(apath, "r");
        assert(af != NULL);
        char line[128] = "";
        assert(fgets(line, sizeof(line), af) != NULL);
        fclose(af);
        assert(strcmp(line, "64:ff9b::/96 rfc8781\n") == 0);

        retract_active_prefix(dir);
        assert(access(apath, F_OK) != 0);

        char cfgpath[1024], stale[1040];
        snprintf(cfgpath, sizeof(cfgpath), "%s/tayga.conf", dir);
        snprintf(stale, sizeof(stale), "%s/tayga.conf.ra.123456", dir);
        int fd = open(cfgpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        assert(fd >= 0); close(fd);
        fd = open(stale, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        assert(fd >= 0); close(fd);

        remove_stale_snapshots(cfgpath);
        assert(access(cfgpath, F_OK) == 0);
        assert(access(stale, F_OK) != 0);
        unlink(cfgpath);
        rmdir(dir);

        char *short_argv[] = { "pref64-discover", "--supervise-ra", "/etc/tayga.conf", "--" };
        assert(supervise_ra(4, short_argv) == 2);
        char *rel_cfg_argv[] = { "pref64-discover", "--supervise-ra", "tayga.conf", "--", "true" };
        assert(supervise_ra(5, rel_cfg_argv) == 2);
        char *bad_flag_argv[] = { "pref64-discover", "--supervise-ra", "/etc/tayga.conf", "--bad-flag", "x", "--", "true" };
        assert(supervise_ra(7, bad_flag_argv) == 2);
        char *rel_rt_argv[] = { "pref64-discover", "--supervise-ra", "/etc/tayga.conf", "--runtime-dir", "rel", "--", "true" };
        assert(supervise_ra(7, rel_rt_argv) == 2);
        char *missing_cfg_argv[] = { "pref64-discover", "--supervise-ra", "/tmp/nonexistent_tayga_ra.conf", "--", "true" };
        assert(supervise_ra(5, missing_cfg_argv) == 1);
        char *bad_router_argv[] = { "pref64-discover", "--supervise-ra", "/etc/tayga.conf", "--trusted-router", "2001:db8::1", "--", "true" };
        assert(supervise_ra(7, bad_router_argv) == 2);
        char *bad_router2_argv[] = { "pref64-discover", "--supervise-ra", "/etc/tayga.conf", "--trusted-router", "not-an-ip", "--", "true" };
        assert(supervise_ra(7, bad_router2_argv) == 2);
        printf("PASS: ra_supervisor helpers and CLI argument validation\n");
    }
#endif

#ifdef __linux__
    /* tun_probe checksum and validation unit tests */
    {
        uint8_t ip4_hdr[20] = {
            0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00,
            0x40, 0x01, 0x00, 0x00, 192, 0, 2, 1, 192, 0, 2, 2
        };
        uint16_t ck = inet_cksum(ip4_hdr, sizeof(ip4_hdr), 0);
        ip4_hdr[10] = (uint8_t)(ck >> 8);
        ip4_hdr[11] = (uint8_t)(ck & 0xff);
        assert(inet_cksum(ip4_hdr, sizeof(ip4_hdr), 0) == 0);

        struct in6_addr s6, d6;
        assert(inet_pton(AF_INET6, "2001:db8::1", &s6) == 1);
        assert(inet_pton(AF_INET6, "2001:db8::2", &d6) == 1);
        uint8_t icmp6[8] = { 128, 0, 0, 0, 0x54, 0x47, 0x00, 0x01 };
        uint16_t c6 = icmp6_cksum(s6.s6_addr, d6.s6_addr, icmp6, sizeof(icmp6));
        assert(c6 != 0);
        assert(tun_client4("tun0", "bad_ip", "192.0.2.1") == 1);
        assert(tun_client6("tun0", "bad_ip6", "2001:db8::1") == 1);
        printf("PASS: tun_probe checksums and address validation\n");
    }
#endif

    printf("All unit_pref64 tests passed successfully!\n");
    return 0;
}
