/*
 *  unit_conffile.c - Unit test for conffile.c
 *
 *  part of TAYGA <https://github.com/apalrd/tayga>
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

#include "unit.h"
#include "tayga.h"

/* In tests, free previous config allocations before reinitializing */
#define config_init() do { config_free(); (config_init)(); } while(0)

/* Test copy of gcfg */
static struct config tcfg;

/* Map4/Map6 lists as strings */
static char *tmap4[100] = {0};
static char *tmap6[100] = {0};

/* IP / Route lists as strings (IPv4 first) */
static char *tun_ip[100] = {0};
static char *tun_route[100] = {0};

/* Function to simulate getenv
 * set getenv_case to a nonzero number to change the return
 * Then verify that it is zero and has been read
 */
static int getenv_case = 0;
char * getenv(const char * var) {
    if(strcmp(var,"STATE_DIRECTORY")) return NULL;
    int temp = getenv_case;
    getenv_case = 0;
    switch(temp) {
    case 1: /* Correct value */
        return "/var/lib/tayga";
    case 2: /* relative path */
        return "var/lib/tayga";
    case 3: /* way too long */
        return  "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var";
    case 4: /* Multiple directories */
        return "/var/lib/tayga:/var/db/tayga";
    default:
        expect(0,"Unknown Getenv Call");
        return NULL;
    }

}

/* Function to compare tcfg to gcfg */
void test_config_compare(void) {
    /* Compare every field in the struct */
    expects(gcfg.tundev, tcfg.tundev, IFNAMSIZ, "tundev");
    expects(gcfg.data_dir, tcfg.data_dir, 512, "data_dir");
    expects(gcfg.map_file, tcfg.map_file, 512, "map_file");
    expectl(gcfg.local_addr4.s_addr, tcfg.local_addr4.s_addr, "local_addr4");
    expectl(gcfg.local_addr6.s6_addr32[0],tcfg.local_addr6.s6_addr32[0], "local_addr6[0]");
    expectl(gcfg.local_addr6.s6_addr32[1],tcfg.local_addr6.s6_addr32[1], "local_addr6[1]");
    expectl(gcfg.local_addr6.s6_addr32[2],tcfg.local_addr6.s6_addr32[2], "local_addr6[2]");
    expectl(gcfg.local_addr6.s6_addr32[3],tcfg.local_addr6.s6_addr32[3], "local_addr6[3]");
    expectl(gcfg.dyn_min_lease, tcfg.dyn_min_lease, "dyn_min_lease");
    expectl(gcfg.dyn_max_lease, tcfg.dyn_max_lease, "dyn_max_lease");
    expectl(gcfg.max_commit_delay, tcfg.max_commit_delay, "max_commit_delay");
    expectl(gcfg.hash_bits,tcfg.hash_bits, "hash_bits");
    expectl(gcfg.cache_size,tcfg.cache_size, "cache_size");
    expectl(gcfg.ipv6_offlink_mtu,tcfg.ipv6_offlink_mtu, "ipv6_offlink_mtu");
    expectl(gcfg.workers,tcfg.workers, "workers");
    expectl(gcfg.mtu,tcfg.mtu, "mtu");
    expectl(gcfg.wkpf_strict, tcfg.wkpf_strict, "wkpf_strict");
    expectl(gcfg.log_opts, tcfg.log_opts, "log_opts");
    expectl(gcfg.udp_cksum_mode, tcfg.udp_cksum_mode, "udp_cksum_mode");
    expectl(gcfg.tun_offload, tcfg.tun_offload, "tun_offload");
    expectl(gcfg.tun_up, tcfg.tun_up, "tun_up");
    expectl(gcfg.dispatch_mode, tcfg.dispatch_mode, "dispatch_mode");
    expectl(gcfg.async_tun, tcfg.async_tun, "async_tun");
    expectl(gcfg.tun_steering_flows, tcfg.tun_steering_flows, "tun_steering_flows");
    expectl(gcfg.tun_steering_effective, 0, "tun_steering_effective");
    expectl(gcfg.tun_steering_errno, 0, "tun_steering_errno");

    /* Pointers in gcfg which are not touched by conffile.c */
    expectl(gcfg.tun_fd, 0, "tun_fd");

    int count = 0, expect_count = 0;
	struct list_head *entry;
    char addrbuf[64], addrbuf2[64];
    char linebuf[512], namebuf[64];
    /* Iterate over map4 list and compare length */
	list_for_each(entry, &gcfg.map4_list) {
        count++;
    }
    for(expect_count = 0; tmap4[expect_count];expect_count++) ;
    expectl(count,expect_count,"map4 length");

    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of lists as strings */
        list_for_each(entry, &gcfg.map4_list) {
            struct map4 *s4;
            sprintf(namebuf,"map4[%d]",count);
            s4 = list_entry(entry, struct map4, list);
            sprintf(linebuf,"%s/%d type %d mask %s",
                inet_ntop(AF_INET,&s4->addr,addrbuf,64),
                s4->prefix_len,s4->type,
                inet_ntop(AF_INET,&s4->mask,addrbuf2,64));
            expects(linebuf,tmap4[count],512,namebuf);
            count++;
        }
	}

    /* Iterate over map6 list and compare length */
    count = 0;
	list_for_each(entry, &gcfg.map6_list) {
        count++;
    }
    for(expect_count = 0; tmap6[expect_count];expect_count++) ;
    expectl(count,expect_count,"map6 length");

    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of lists as strings */
        list_for_each(entry, &gcfg.map6_list) {
            struct map6 *s6;
            sprintf(namebuf,"map6[%d]",count);
            s6 = list_entry(entry, struct map6, list);
            sprintf(linebuf,"%s/%d type %d mask %s",
                inet_ntop(AF_INET6,&s6->addr,addrbuf,64),
                s6->prefix_len,s6->type,
                inet_ntop(AF_INET6,&s6->mask,addrbuf2,64));
            expects(linebuf,tmap6[count],512,namebuf);
            count++;
        }
	}


    /* Iterate over ip4 + ip6 list and compare length */
    count = 0;
	list_for_each(entry, &gcfg.tun_ip4_list) {
        count++;
    }
	list_for_each(entry, &gcfg.tun_ip6_list) {
        count++;
    }
    for(expect_count = 0; tun_ip[expect_count];expect_count++) ;
    expectl(count,expect_count,"tun_ip length");


    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of ip4 list as strings */
        list_for_each(entry, &gcfg.tun_ip4_list) {
            struct tun_ip4 *ip4;
            sprintf(namebuf,"tun_ip[%d]",count);
            ip4 = list_entry(entry, struct tun_ip4, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET,&ip4->addr,addrbuf,64),
                ip4->prefix_len);
            expects(linebuf,tun_ip[count],512,namebuf);
            count++;
        }

        /* Compare contents of ip6 list as strings */
        list_for_each(entry, &gcfg.tun_ip6_list) {
            struct tun_ip6 *ip6;
            sprintf(namebuf,"tun_ip[%d]",count);
            ip6 = list_entry(entry, struct tun_ip6, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET6,&ip6->addr,addrbuf,64),
                ip6->prefix_len);
            expects(linebuf,tun_ip[count],512,namebuf);
            count++;
        }
    }

    /* Iterate over rt4 and rt6 lists and compare length */
    count = 0;
	list_for_each(entry, &gcfg.tun_rt4_list) {
        count++;
    }
	list_for_each(entry, &gcfg.tun_rt6_list) {
        count++;
    }
    for(expect_count = 0; tun_route[expect_count];expect_count++) ;
    expectl(count,expect_count,"tun_route length");

    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of ip4 list as strings */
        list_for_each(entry, &gcfg.tun_rt4_list) {
            struct tun_ip4 *ip4;
            sprintf(namebuf,"tun_route[%d]",count);
            ip4 = list_entry(entry, struct tun_ip4, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET,&ip4->addr,addrbuf,64),
                ip4->prefix_len);
            expects(linebuf,tun_route[count],512,namebuf);
            count++;
        }

        /* Compare contents of ip6 list as strings */
        list_for_each(entry, &gcfg.tun_rt6_list) {
            struct tun_ip6 *ip6;
            sprintf(namebuf,"tun_route[%d]",count);
            ip6 = list_entry(entry, struct tun_ip6, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET6,&ip6->addr,addrbuf,64),
                ip6->prefix_len);
            expects(linebuf,tun_route[count],512,namebuf);
            count++;
        }
    }

    /* Structs */
    //expect(gcfg.map6_list == tcfg.map6_list, "map6_list");
    //expect(gcfg.map4_list == tcfg.map4_list, "map4_list");
    //expect(gcfg.dynamic_pool == tcfg.dynamic_pool, "dynamic_pool");
    //expect(gcfg.hash_table4 == tcfg.hash_table4, "hash_table4");
    //expect(gcfg.hash_table6 == tcfg.hash_table6, "hash_table6");

}

/**
 * @brief Test function config_init
 */
void test_config_init(void) {
    printf("TEST CASES FOR CONFIG INIT\n");
    /* Setup gcfg invalid */
    memset(&gcfg,0xbeefcafe,sizeof(struct config));

    /* Call config_init */
    (config_init)();

    /* Setup expected outputs */
    tcfg.dyn_min_lease = 7440;
    tcfg.dyn_max_lease = 1209600;
    tcfg.max_commit_delay = 302400;
    tcfg.hash_bits = 14;
    tcfg.cache_size = 1<<13;
    tcfg.wkpf_strict = 1;
    tcfg.workers = -1;
    tcfg.tun_offload = TUN_OFFLOAD_AUTO;
    tcfg.tun_up = 0;

    /* Make sure config is the size we expect
     * This ensures the test has been updated for new variables
     * Only run this test case on amd64, since struct packing is not
     * the same on all platforms
     */
#if defined(__amd64__) && defined(__linux__)
    if(!print_fail_only) printf("TEST CASE: config struct size\n");
    expectl(sizeof(struct config),5400,"sizeof");
#endif

    /* Compare to our initialized tcfg */
    if(!print_fail_only) printf("TEST CASE: config_init\n");
    test_config_compare();
}

void test_config_read(void) {
    FILE* fd;
    char * conffile;
    char * testcase;

    printf("TEST CASES FOR CONFIG READ\n");

    /* conf file pointer is null */
    if(!print_fail_only) printf("TEST CASE: conffile is null\n");
    expect(config_read(NULL),"Failed");

    /* conf file does not exist */
    if(!print_fail_only) printf("TEST CASE: conffile does not exist\n");
    expect(config_read("empty.conf"),"Failed");


    /* Example config */
    conffile = TAYGA_TEST_ROOT "/packaging/tayga.conf.example";
    if(!print_fail_only) printf("TEST CASE: example conf file\n");
    config_init();
    expect(!config_read(conffile),"Passed");
    tcfg.wkpf_strict = 0;
    strcpy(tcfg.tundev,"nat64");
    tcfg.local_addr4.s_addr = htonl(0xc0a8ff01);
    /* Two map4 entries */
    tmap4[0] = "192.168.255.0/24 type 2 mask 255.255.255.0";
    tmap4[1] = "0.0.0.0/0 type 1 mask 0.0.0.0";
    tmap4[2] = 0;
    tmap6[0] = "2001:db8:1:ffff::/96 type 1 mask ffff:ffff:ffff:ffff:ffff:ffff::";
    tmap6[1] = 0;
    test_config_compare();


    /* Test Case 1 - blank conf file */
    conffile = "unit_conffile.conf";
    if(!print_fail_only) printf("TEST CASE: blank conf file\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "#this file is empty\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Passed");
    tcfg.data_dir[0] = 0;
    tcfg.tundev[0] = 0;
    tcfg.local_addr4.s_addr = 0;
    tcfg.wkpf_strict = 1;
    tmap4[0] = 0;
    tmap6[0] = 0;
    test_config_compare();

    /* Test Case - duplicate tun devs */
    if(!print_fail_only) printf("TEST CASE: duplicate tun dev\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-device nat64\ntun-device clat";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - duplicate ipv4-addr's */
    if(!print_fail_only) printf("TEST CASE: duplicate ipv4-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 192.168.255.1\nipv4-addr 192.168.255.2\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - ipv4-addr is not a v4-addr */
    if(!print_fail_only) printf("TEST CASE: invalid ipv4-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - ipv4-addr is reserved */
    if(!print_fail_only) printf("TEST CASE: reserved v4-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 127.0.1.1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - ipv6-addr duplicate */
    if(!print_fail_only) printf("TEST CASE: duplicate ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv6-addr 2001:db8::1\nipv6-addr 2001:db8::2";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - invalid ipv6-addr */
    if(!print_fail_only) printf("TEST CASE: invalid ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv6-addr 2001:db8::hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - ipv4-6-addr reserved */
    if(!print_fail_only) printf("TEST CASE: reserved ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv6-addr fe80::1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - prefix has host bits set */
    if(!print_fail_only) printf("TEST CASE: prefix has host bits set\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::6/96\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - prefix reserved */
    if(!print_fail_only) printf("TEST CASE: prefix reserved\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix fe80::/96\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - prefix invalid length */
    if(!print_fail_only) printf("TEST CASE: prefix invalid length\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/95\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - prefix duplicate */
    if(!print_fail_only) printf("TEST CASE: prefix duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\nprefix 64:ff9b:1::/96";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - wkpf strict not a known string */
    if(!print_fail_only) printf("TEST CASE: wkpf invalid\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "wkpf-strict hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - udp cksum mode invalid */
    if(!print_fail_only) printf("TEST CASE: udp cksum mode invalid\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "udp-cksum-mode hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - map invalid v4 addr */
    if(!print_fail_only) printf("TEST CASE: map invalid v4\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 192.168.fe.0 2001:db8::3\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - map invalid v6 addr */
    if(!print_fail_only) printf("TEST CASE: map invalid v6\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 192.168.255.0 2001:db8::hi\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - map insufficient IPv6 suffix space */
    if(!print_fail_only) printf("TEST CASE: map insufficient IPv6 suffix space\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/24 2001:db8::/124\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - v4 has reserved addr */
    if(!print_fail_only) printf("TEST CASE: map reserved 4\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 233.0.1.1/24 2001:db8::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - v6 has reserved addr */
    if(!print_fail_only) printf("TEST CASE: map reserved 6\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 192.168.0.0/24 fe80::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - conflict */
    if(!print_fail_only) printf("TEST CASE: map4 overlaps\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/24 2001:db8::/120\nmap 192.168.254.0/24 2001:db8::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - conflict */
    if(!print_fail_only) printf("TEST CASE: map6 overlaps\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map 192.168.253.0/24 2001:db8::/120\nmap 192.168.254.0/24 2001:db8::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - dyn pool duplicate */
    if(!print_fail_only) printf("TEST CASE: dynamic pool duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 192.168.255.0/24\ndynamic-pool 192.168.254.0/24\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - dyn pool invalid v4 */
    if(!print_fail_only) printf("TEST CASE: dynamic pool duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 192.268.254.0/24\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - dyn pool reserved */
    if(!print_fail_only) printf("TEST CASE: dynamic pool reserved\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 225.0.0.1/16\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - dyn pool /32 */
    if(!print_fail_only) printf("TEST CASE: dynamic pool /32\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 192.168.100.1/32\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - data dir duplicate */
    if(!print_fail_only) printf("TEST CASE: data dir duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "data-dir /var/lib/tayga\ndata-dir /var/spool/tayga\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - data dir invalid */
    if(!print_fail_only) printf("TEST CASE: data dir relative\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "data-dir var/spool/tayga\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - runtime dir duplicate */
    if(!print_fail_only) printf("TEST CASE: runtime dir duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "runtime-dir /run/tayga\nruntime-dir /var/run/tayga\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - runtime dir invalid */
    if(!print_fail_only) printf("TEST CASE: runtime dir relative\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "runtime-dir run/tayga\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - map file duplicate */
    printf("TEST CASE: map file duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "map-file /var/lib/tayga/static.map\nmap-file static.map\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 1500\nofflink-mtu 1440\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu too low\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 1200\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu too high\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 120000\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu not a number\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 0x1235\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");


    /* Test Case - workers  */
    if(!print_fail_only) printf("TEST CASE: workers duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "workers 6\nworkesr 4\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - workers  */
    if(!print_fail_only) printf("TEST CASE: workers too low\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "workers -1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - workers */
    if(!print_fail_only) printf("TEST CASE: workers too high\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "workers 12000\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

#if MAX_WORKERS <= 0
    /* Test Case - workers are zero, but max workers is configured to zero */
    if(!print_fail_only) printf("TEST CASE: workers compiled to zero\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "workers 0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

#endif

    /* Test Case - workers  */
    if(!print_fail_only) printf("TEST CASE: workers not a number\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "workers 0x6\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - log duplicate*/
    if(!print_fail_only) printf("TEST CASE: log duplicate\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "log drop\nlog reject\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - log invalid arg*/
    if(!print_fail_only) printf("TEST CASE: log invalid arg\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "log something\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");


    /* Test Case - tun-offload invalid */
    if(!print_fail_only) printf("TEST CASE: tun-offload invalid\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-offload something\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-offload tcp */
    if(!print_fail_only) printf("TEST CASE: tun-offload tcp\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-offload tcp\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Passed");
    expectl(gcfg.tun_offload, TUN_OFFLOAD_TCP, "tun_offload");

    /* Test Case - experimental UDP segmentation offload */
    if(!print_fail_only) printf("TEST CASE: tun-offload udp\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-offload udp\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(!config_read(conffile),"Passed");
    expectl(gcfg.tun_offload, TUN_OFFLOAD_UDP, "tun_offload");

    /* Test Case - tun-up invalid  */
    if(!print_fail_only) printf("TEST CASE: tun-up invalid\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-up hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-up blank  */
    if(!print_fail_only) printf("TEST CASE: tun-up blank\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-up\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip blank */
    if(!print_fail_only) printf("TEST CASE: tun-ip blank\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip garbage */
    if(!print_fail_only) printf("TEST CASE: tun-ip garbage\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip invalid ipv6 too long */
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv6 too long\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 2001:db8::1/129\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip invalid ipv6 too short */
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv6 too short\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 2001:db8::1/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip invalid ipv6 not a number */
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv6 not a number\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 2001:db8::1/hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");


    /* Test Case - tun-ip invalid ipv4 hex*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 hex\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0.b\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip invalid ipv4 not enough digits*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 not enough digits\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip invalid ipv4 prefix low*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 prefix low\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0.0/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-ip invalid ipv4 prefix high*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 prefix high\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0.0/33\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route garbage */
    if(!print_fail_only) printf("TEST CASE: tun-route garbage\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route invalid ipv6 too long */
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv6 too long\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 2001:db8::1/129\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route invalid ipv6 too short */
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv6 too short\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 2001:db8::1/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route invalid ipv6 not a number */
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv6 not a number\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 2001:db8::1/hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");


    /* Test Case - tun-route invalid ipv4 hex*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 hex\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0.b\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route invalid ipv4 not enough digits*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 not enough digits\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route invalid ipv4 prefix low*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 prefix low\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0.0/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - tun-route invalid ipv4 prefix high*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 prefix high\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0.0/33\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - unknown option  */
    if(!print_fail_only) printf("TEST CASE: unknown option\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "unbknown 4\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - unknown option  */
    if(!print_fail_only) printf("TEST CASE: too many tokens\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "log a b c d e f g h i j k l m n o p\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Test Case - unknown option  */
    if(!print_fail_only) printf("TEST CASE: wrong number of args\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 192.168.0.0 192.168.1.0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");

    /* Parse all config options */
    testcase = "#config for tayga\n"
        "tun-device nat64\n"
        "ipv4-addr 192.168.255.1\n"
        "ipv6-addr 2001:db8:1::2\n"
        "prefix 64:ff9b::/96\n"
        "wkpf-strict yes\n"
        "dynamic-pool 192.168.255.0/24\n"
        "data-dir /var/lib/tayga\n"
        "map-file static.map\n"
        "map 192.168.5.42 2001:db8:1:4444::1\n"
        "map 192.168.6.0/24 2001:db8:1:4445::/120\n"
        "udp-cksum-mode drop\n"
        "log drop reject icmp self dyn \n"
        "offlink-mtu 1492\n"
#if MAX_WORKERS > 0
        "workers 7\n"
#endif
        "tun-offload tcp\n"
        "tun-up yes\n"
        "tun-ip 192.168.0.0/24\n"
        "tun-ip 2001:db8:6969::/64\n"
        "tun-route 192.168.255.0/24\n"
        "tun-route 64:ff9b::/96\n";
    if(!print_fail_only) printf("TEST CASE: all config options\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Passed");
    strcpy(tcfg.data_dir,"/var/lib/tayga");
    strcpy(tcfg.tundev,"nat64");
    strcpy(tcfg.map_file,"static.map");
    tcfg.local_addr4.s_addr = htonl(0xc0a8ff01);
    tcfg.local_addr6.s6_addr32[0] = htonl(0x20010db8);
    tcfg.local_addr6.s6_addr32[1] = htonl(0x00010000);
    tcfg.local_addr6.s6_addr32[3] = htonl(0x00000002);
    tcfg.ipv6_offlink_mtu = 1492;
#if MAX_WORKERS > 0
    tcfg.workers = 7;
#else
    tcfg.workers = -1;
#endif
    tcfg.tun_offload = TUN_OFFLOAD_TCP;
    tcfg.log_opts = (LOG_OPT_DROP | LOG_OPT_ICMP | LOG_OPT_REJECT | LOG_OPT_SELF | LOG_OPT_DYN | LOG_OPT_CONFIG);
    tcfg.tun_up = 1;
    tmap4[0] = "192.168.5.42/32 type 0 mask 255.255.255.255";
    tmap4[1] = "192.168.255.0/24 type 2 mask 255.255.255.0";
    tmap4[2] = "192.168.6.0/24 type 0 mask 255.255.255.0";
    tmap4[3] = "0.0.0.0/0 type 1 mask 0.0.0.0";
    tmap4[4] = 0;
    tmap6[0] = "2001:db8:1:4444::1/128 type 0 mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    tmap6[1] = "2001:db8:1:4445::/120 type 0 mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00";
    tmap6[2] = "64:ff9b::/96 type 1 mask ffff:ffff:ffff:ffff:ffff:ffff::";
    tmap6[3] = 0;
    tun_ip[0] = "192.168.0.0/24";
    tun_ip[1] = "2001:db8:6969::/64";
    tun_ip[2] = 0;
    tun_route[0] = "192.168.255.0/24";
    tun_route[1] = "64:ff9b::/96";
    tun_route[2] = 0;
    test_config_compare();
}

void test_config_validate() {
    char * conffile = "unit_conffile.conf";
    FILE * fd;
    char * testcase;
    tmap4[0] = 0;
    tmap6[0] = 0;

    printf("TEST CASES FOR CONFIG VALIDATE\n");

    /* No config loading has been done */
    if(!print_fail_only) printf("TEST CASE: no config loaded\n");
    
    config_init();
    expect(config_validate(),"Validate Failed");

    /* Empty conf file */
    if(!print_fail_only) printf("TEST CASE: read an empty conf file\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "#hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");


    /* Only a prefix */
    if(!print_fail_only) printf("TEST CASE: prefix only\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* ipv4-addr */
    if(!print_fail_only) printf("TEST CASE: prefix, ipv4\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* ipv4-addr overlaps with map */
    if(!print_fail_only) printf("TEST CASE: ipv4 overlaps with map\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "map 192.168.255.0 2001:db8::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");


    /* ipv6-addr is within well known prefix */
    if(!print_fail_only) printf("TEST CASE: ipv6 within wkpf\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 64:ff9b::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* ipv6-addr is within configured prefix */
    if(!print_fail_only) printf("TEST CASE: ipv6 within prefix\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 3fff:6464::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 3fff:6464::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* ipv6-addr overlap */
    if(!print_fail_only) printf("TEST CASE: ipv6 within prefix\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 2001:db8::1\n"
        "map 192.168.255.1 2001:db8::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* prefix not specified */
    if(!print_fail_only) printf("TEST CASE: no prefix no ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 192.168.255.0\n"
        "map 192.168.255.1 2001:db8::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* no tun device */
    if(!print_fail_only) printf("TEST CASE: no tun-device\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 2001:db8::1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* wkfp not strict and non global addr */
    if(!print_fail_only) printf("TEST CASE: no prefix no ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    /* Combined with offlink MTU test*/
    gcfg.ipv6_offlink_mtu = 0;
    expect(!config_validate(),"Validate Passed");
    expectl(gcfg.ipv6_offlink_mtu,MTU_MIN,"Min MTU");
    expectl(getenv_case,0,"Getenv Called");
    /* Combined with STATE_DIRECTORY test */
    expects(gcfg.data_dir,"/var/lib/tayga",15,"data_dir");

    /* state directory not absolute */
    if(!print_fail_only) printf("TEST CASE: state dir not absolute\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 2;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* state directory too long */
    if(!print_fail_only) printf("TEST CASE: state dir too long\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 3;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");

    /* state directory multiple paths */
    if(!print_fail_only) printf("TEST CASE: state dir multiple paths\n");
    fd = fopen(conffile,"w");
    expect(fd != NULL,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 4;
    expect(!config_read(conffile),"Read Passed");
    expect(!config_validate(),"Validate Passed");
    expectl(getenv_case,0,"Getenv Called");
    expects(gcfg.data_dir,"/var/lib/tayga",15,"data_dir");
}

/* MEM-002/STAB-005: strict prefix-length parsing for tun-ip / tun-route. */
static void test_tun_prefix_parse(void) {
    static const struct { const char *line; int ok; } cases[] = {
        {"tun-ip 192.0.2.1/24\n", 1},
        {"tun-ip 2001:db8::1/64\n", 1},
        {"tun-ip 192.0.2.1\n", 1},
        {"tun-ip 192.0.2.1/0\n", 1},
        {"tun-ip 192.0.2.1/33\n", 0},
        {"tun-ip 2001:db8::1/129\n", 0},
        {"tun-ip 192.0.2.1/4294967297\n", 0},	/* int overflow used to wrap to 1 */
        {"tun-ip 192.0.2.1/-1\n", 0},
        {"tun-ip 192.0.2.1/ 8\n", 0},
        {"tun-ip 192.0.2.1/8x\n", 0},
        {"tun-ip 192.0.2.1/\n", 0},
        {"tun-route 10.0.0.0/8\n", 1},
        {"tun-route 10.0.0.0/99999999999\n", 0},
        {"tun-route not-an-address/8\n", 0},
    };
    char *conffile = "unit_conffile.conf";
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        FILE *fd = fopen(conffile, "w");
        expect(fd != NULL, "fopen");
        if (!fd) return;
        fputs(cases[i].line, fd);
        fclose(fd);
        config_init();
        int rc = config_read(conffile);
        if (!print_fail_only) printf("TEST CASE: %s", cases[i].line);
        expect(cases[i].ok ? !rc : rc, cases[i].ok ? "accepted" : "rejected");
    }
}

#ifdef __linux__
/* worker-affinity accepts on, off or a CPU list; anything else is rejected. */
static void test_worker_affinity_list(void) {
    static const struct { const char *line; int ok; int mode; int count; int first; int last; } cases[] = {
        {"worker-affinity on\n", 1, 1, 0, 0, 0},
        {"worker-affinity off\n", 1, 0, 0, 0, 0},
        {"worker-affinity 4\n", 1, 2, 1, 4, 4},
        {"worker-affinity 4-6\n", 1, 2, 3, 4, 6},
        {"worker-affinity 4-6,8\n", 1, 2, 4, 4, 8},
        {"worker-affinity 0,2,4\n", 1, 2, 3, 0, 4},
        {"worker-affinity 6-4\n", 0, 0, 0, 0, 0},	/* reversed range */
        {"worker-affinity 4-\n", 0, 0, 0, 0, 0},
        {"worker-affinity ,4\n", 0, 0, 0, 0, 0},
        {"worker-affinity 4,,5\n", 0, 0, 0, 0, 0},
        {"worker-affinity 4x\n", 0, 0, 0, 0, 0},
        {"worker-affinity 99999\n", 0, 0, 0, 0, 0},
        {"worker-affinity 0-100\n", 0, 0, 0, 0, 0},	/* more than WORKER_CPU_MAX CPUs */
    };
    char *conffile = "unit_conffile.conf";
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        FILE *fd = fopen(conffile, "w");
        expect(fd != NULL, "fopen");
        if (!fd) return;
        fputs(cases[i].line, fd);
        fclose(fd);
        config_init();
        int rc = config_read(conffile);
        if (!print_fail_only) printf("TEST CASE: %s", cases[i].line);
        expect(cases[i].ok ? !rc : rc, cases[i].ok ? "accepted" : "rejected");
        if (cases[i].ok && !rc) {
            expectl(gcfg.worker_affinity, cases[i].mode, "mode");
            expectl(gcfg.worker_cpu_count, cases[i].count, "cpu count");
            if (cases[i].count) {
                expectl(gcfg.worker_cpu[0], cases[i].first, "first cpu");
                expectl(gcfg.worker_cpu[gcfg.worker_cpu_count - 1], cases[i].last, "last cpu");
            }
        }
    }
}
#endif

/* hash-bits follows cache-size unless it is set explicitly. */
static void test_hash_bits_derivation(void) {
    static const struct { const char *text; int expect_bits; } cases[] = {
        {"cache-size 100\n", 8},
        {"cache-size 8192\n", 14},
        {"cache-size 4194304\n", 14},
        {"cache-size 100\nhash-bits 10\n", 10},
    };
    char *conffile = "unit_conffile.conf";
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        FILE *fd = fopen(conffile, "w");
        expect(fd != NULL, "fopen");
        if (!fd) return;
        fputs("tun-device nat64\nipv4-addr 192.168.255.1\nipv6-addr 2001:db8:1::2\nprefix 64:ff9b::/96\n"
              "dynamic-pool 192.168.255.0/24\ndata-dir /var/lib/tayga\n", fd);
        fputs(cases[i].text, fd);
        fclose(fd);
        config_init();
        int rc = config_read(conffile);
        expect(!rc, "read");
        getenv_case = 1;
        rc = config_validate();
        getenv_case = 0;
        if (!print_fail_only) printf("TEST CASE: hash bits for \"%s\"\n", cases[i].text);
        expect(!rc, "validate");
        expectl(gcfg.hash_bits, cases[i].expect_bits, "hash_bits");
    }
}

static void test_extra_directives(void) {
    char conffile[] = "unit_conffile_extra.conf";
    FILE *fd = fopen(conffile, "w");
    expect(fd != NULL, "fopen");
    if (!fd) return;
    const char *cfg =
        "tun-device nat64\n"
        "ipv4-addr 192.0.2.254\n"
        "ipv6-addr 2001:db8:ffff::fe\n"
        "prefix 64:ff9b::/96\n"
        "icmp-rate-limit 50\n"
        "flow-label compute\n"
        "strict-frag-hdr yes\n"
        "tun-steering flows\n"
        "icmp-v4-pool 198.51.100.128/28\n";
    fwrite(cfg, strlen(cfg), 1, fd);
    fclose(fd);

    config_init();
    getenv_case = 1;
    expect(!config_read(conffile), "Read extra directives");
    expect(!config_validate(), "Validate extra directives");
    expectl(getenv_case, 0, "Getenv Called");
    expectl(gcfg.icmp_rate_limit, 50, "icmp_rate_limit");
    expectl(gcfg.flow_label_mode, FLOW_LABEL_COMPUTE, "flow_label_mode");
    expectl(gcfg.tun_steering_flows, 1, "tun_steering_flows");
    expectl(gcfg.icmp_v4_pool_len, 28, "icmp_v4_pool_len");
    unlink(conffile);

    /* Reject duplicate / invalid icmp-v4-pool */
    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open bad icmp-v4-pool conf");
    fputs("tun-device nat64\nipv4-addr 192.0.2.1\nipv6-addr 2001:db8::1\n"
          "icmp-v4-pool 198.51.100.128/28\nicmp-v4-pool 198.51.100.144/28\n", fd);
    fclose(fd);
    config_init();
    expect(config_read(conffile) != 0, "Duplicate icmp-v4-pool rejected");
    unlink(conffile);

    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open reserved icmp-v4-pool conf");
    fputs("tun-device nat64\nipv4-addr 192.0.2.1\nipv6-addr 2001:db8::1\n"
          "icmp-v4-pool 127.0.0.0/8\n", fd);
    fclose(fd);
    config_init();
    expect(config_read(conffile) != 0, "Reserved icmp-v4-pool rejected");
    unlink(conffile);
}

static void test_config_reload(void) {
    char conffile[] = "/tmp/tayga_unit_reload.conf";
    FILE *fd;

    printf("TEST CASES FOR CONFIG RELOAD\n");

    config_init();
    pthread_mutex_init(&gcfg.map_mutex, NULL);
    pthread_mutex_init(&gcfg.cache_mutex, NULL);

    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open initial reload conf");
    fputs("tun-device nat64\n"
          "ipv4-addr 192.0.2.1\n"
          "ipv6-addr 2001:db8::1\n"
          "prefix 64:ff9b::/96\n"
          "wkpf-strict yes\n"
          "offlink-mtu 1400\n"
          "icmp-rate-limit 500\n"
          "map 192.0.2.10 2001:db8::10\n", fd);
    fclose(fd);

    getenv_case = 1;
    expect(config_read(conffile) == 0, "Initial reload conf read");
    expect(config_validate() == 0, "Initial reload conf validate");
    expectl(getenv_case, 0, "Initial Getenv Called");
    expectl(gcfg.maps_immutable, 1, "Initial maps_immutable");
    expectl(gcfg.ipv6_offlink_mtu, 1400, "Initial ipv6_offlink_mtu");
    expectl(gcfg.icmp_rate_limit, 500, "Initial icmp_rate_limit");

    /* Reload with updated static map and scalar settings */
    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open updated reload conf");
    fputs("tun-device nat64\n"
          "ipv4-addr 192.0.2.1\n"
          "ipv6-addr 2001:db8::1\n"
          "prefix 64:ff9b::/96\n"
          "wkpf-strict no\n"
          "offlink-mtu 1480\n"
          "icmp-rate-limit 1200\n"
          "map 192.0.2.20 2001:db8::20\n", fd);
    fclose(fd);

    getenv_case = 1;
    expect(config_reload(conffile) == 0, "Valid config_reload succeeds");
    expectl(getenv_case, 0, "Reload Getenv Called");
    expectl(gcfg.wkpf_strict, 0, "Reloaded wkpf_strict");
    expectl(gcfg.ipv6_offlink_mtu, 1480, "Reloaded ipv6_offlink_mtu");
    expectl(gcfg.icmp_rate_limit, 1200, "Reloaded icmp_rate_limit");

    struct in_addr a4;
    struct in6_addr a6;
    inet_pton(AF_INET, "192.0.2.20", &a4);
    expect(map_ip4_to_ip6(&a6, &a4) == 0, "Reloaded map 192.0.2.20 lookup");

    /* Invalid config reload must be rejected and retain active state */
    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open invalid reload conf");
    fputs("tun-device nat64\n"
          "unknown-directive foo\n", fd);
    fclose(fd);
    expect(config_reload(conffile) != 0, "Invalid config_reload rejected");
    expectl(gcfg.ipv6_offlink_mtu, 1480, "Active ipv6_offlink_mtu retained");
    expect(map_ip4_to_ip6(&a6, &a4) == 0, "Active map retained after failed reload");

    /* Switching maps_immutable mode at runtime must be rejected */
    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open mode-switch reload conf");
    fputs("tun-device nat64\n"
          "ipv4-addr 192.0.2.1\n"
          "ipv6-addr 2001:db8::1\n"
          "prefix 64:ff9b::/96\n"
          "dynamic-pool 192.0.2.128/25\n", fd);
    fclose(fd);
    getenv_case = 1;
    expect(config_reload(conffile) != 0, "Switching immutable->dynamic rejected on reload");
    expectl(getenv_case, 0, "Mode-switch Getenv Called");
    expectl(gcfg.maps_immutable, 1, "maps_immutable preserved");

    unlink(conffile);
    config_free();
    pthread_mutex_destroy(&gcfg.cache_mutex);
    pthread_mutex_destroy(&gcfg.map_mutex);
}

static void test_external_reload(void) {
    char conf[] = "external.conf";
    const char *path = "external.map";
    config_init();
    pthread_mutex_init(&gcfg.map_mutex, NULL);
    pthread_mutex_init(&gcfg.cache_mutex, NULL);
    FILE *f = fopen(conf, "w");
    fputs("tun-device nat64\nipv4-addr 192.0.2.1\nipv6-addr 2001:db8::1\n"
          "prefix 64:ff9b::/96\ncache-size 0\nmap-file external.map\n", f);
    fclose(f);
    f = fopen(path, "w");
    fputs("map 192.0.2.9 2001:db8::9\n", f);
    fclose(f);
    getenv_case = 1;
    expect(config_read(conf) == 0 && config_validate() == 0 && addrmap_reload() == 0,
           "External mapping loaded");
    struct in_addr ip;
    struct in6_addr actual, original;
    inet_pton(AF_INET, "192.0.2.9", &ip);
    inet_pton(AF_INET6, "2001:db8::9", &original);
    f = fopen(conf, "a");
    fputs("offlink-mtu 1450\n", f);
    fclose(f);
    int mtu = gcfg.ipv6_offlink_mtu;
    f = fopen(path, "w");
    fputs("map broken\n", f);
    fclose(f);
    for (int missing = 0; missing <= 1; ++missing) {
        if (missing) unlink(path);
        getenv_case = 1;
        expect(config_reload(conf) == ERROR_REJECT, "Reject bad external file on full reload");
        expect(gcfg.ipv6_offlink_mtu == mtu, "Retain scalar settings on failed reload");
        expect(map_ip4_to_ip6(&actual, &ip) == 0 && IN6_ARE_ADDR_EQUAL(&actual, &original),
               "Retain external mapping on failed reload");
    }
    f = fopen(path, "w");
    fputs("map 192.0.2.9 2001:db8::99\n", f);
    fclose(f);
    getenv_case = 1;
    expect(config_reload(conf) == 0 && gcfg.ipv6_offlink_mtu == 1450, "Retry valid reload");
    inet_pton(AF_INET6, "2001:db8::99", &original);
    expect(map_ip4_to_ip6(&actual, &ip) == 0 && IN6_ARE_ADDR_EQUAL(&actual, &original),
           "Publish replacement on successful retry");
    unlink(path);
    unlink(conf);
    config_free();
    pthread_mutex_destroy(&gcfg.cache_mutex);
    pthread_mutex_destroy(&gcfg.map_mutex);
}

static void test_config_reload_dynamic_pool(int dormant) {
    char conffile[] = "/tmp/tayga_unit_reload_dyn.conf";
    FILE *fd;

    printf("TEST CASES FOR CONFIG RELOAD WITH DYNAMIC POOL\n");

    config_init();
    pthread_mutex_init(&gcfg.map_mutex, NULL);
    pthread_mutex_init(&gcfg.cache_mutex, NULL);

    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open dynamic reload conf");
    fputs("tun-device nat64\n"
          "ipv4-addr 192.0.2.1\n"
          "ipv6-addr 2001:db8::1\n"
          "prefix 64:ff9b::/96\n"
          "dynamic-pool 192.0.2.128/25\n", fd);
    fclose(fd);

    getenv_case = 1;
    expect(config_read(conffile) == 0, "Dynamic reload initial read");
    expect(config_validate() == 0, "Dynamic reload initial validate");
    expectl(getenv_case, 0, "Dynamic reload Getenv Called");
    expect(create_cache() == 0, "Create cache for dynamic reload test");
    void *cache_storage = list_entry(gcfg.cache_pool.next, struct cache_entry, list);

    /* Assign a dynamic lease and link a cached entry with CACHE_F_REP_AGEOUT */
    struct in6_addr client6;
    struct in_addr mapped4;
    expect(inet_pton(AF_INET6, "2001:db8::1234", &client6) == 1, "Parse dynamic client IPv6");
    expect(map_ip6_to_ip4(&mapped4, &client6, 1) == 0, "Allocate dynamic lease and cache entry");
    struct map4 *m4 = find_map4(&mapped4);
    expect(m4 != NULL && m4->type == MAP_TYPE_DYNAMIC_HOST, "Dynamic host in map4_list");
    struct map_dynamic *dyn = container_of(m4, struct map_dynamic, map4);
    expect(dyn->cache_entry != NULL, "Dynamic lease linked to cache_entry before reload");
    dyn->cache_entry->last_use = 4242;

    /* 1. Reload keeping same dynamic-pool: cache flushes & clears d->cache_entry */
    getenv_case = 1;
    expect(config_reload(conffile) == 0, "Reload keeping dynamic-pool succeeds");
    expectl(getenv_case, 0, "Dynamic reload Getenv Called");
    expect(dyn->cache_entry == NULL, "SEC-03: d->cache_entry cleared via report_ageout on reload");
    expectl(dyn->last_use, 4242, "SEC-03: d->last_use preserved from cache entry");
    expect(list_empty(&gcfg.cache_active), "Active cache empty after reload");

    if (!dormant) {
        fd = fopen(conffile, "a");
        fputs("map-file lease-conflict.map\n", fd);
        fclose(fd);
        fd = fopen("lease-conflict.map", "w");
        fputs("map 192.0.2.9 2001:db8::1234\n", fd);
        fclose(fd);
        getenv_case = 1;
        expect(config_reload(conffile) == ERROR_REJECT, "File cannot displace active IPv6 lease");
        expect(find_map4(&mapped4) == m4 && !gcfg.map_file[0], "Retain lease and previous path");
        unlink("lease-conflict.map");
    }
    if (dormant) {
        now = dyn->last_use + gcfg.dyn_min_lease + 1;
        gcfg.data_dir[0] = 0;
        dynamic_maint(gcfg.dynamic_pool, 0);
        expect(!list_empty(&gcfg.dynamic_pool->dormant_list), "Lease became dormant");
    }
    struct in_addr reserved = mapped4;
    /* 2. Reload introducing a static map overlapping the active dynamic lease IPv4 */
    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open colliding static map reload conf");
    char mapped4_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &mapped4, mapped4_str, sizeof(mapped4_str));
    fprintf(fd, "tun-device nat64\n"
                "ipv4-addr 192.0.2.1\n"
                "ipv6-addr 2001:db8::1\n"
                "prefix 64:ff9b::/96\n"
                "dynamic-pool 192.0.2.128/25\n"
                "map %s 2001:db8::9999\n", mapped4_str);
    fclose(fd);
    getenv_case = 1;
    expect(config_reload(conffile) == 0, "Reload with colliding static map succeeds");
    expectl(getenv_case, 0, "Dynamic reload Getenv Called");
    uint32_t mapped_cnt = 99, dormant_cnt = 99, free_cnt = 0;
    dynamic_get_stats(&mapped_cnt, &dormant_cnt, &free_cnt);
    expectl(mapped_cnt, 0, "SEC-03: conflicting dynamic lease evicted cleanly");

    /* 3. Allocate again, then reload with a completely different dynamic-pool */
    expect(map_ip6_to_ip4(&mapped4, &client6, 1) == 0, "Re-allocate lease before pool change");
    expect(mapped4.s_addr != reserved.s_addr, "Static IPv4 cannot be reactivated");
    struct in6_addr actual, owner;
    inet_pton(AF_INET6, "2001:db8::9999", &owner);
    expect(map_ip4_to_ip6(&actual, &reserved) == 0 && IN6_ARE_ADDR_EQUAL(&actual, &owner),
           "Reverse lookup still belongs to the static owner");
    addrmap_flush_cache_locked();
    expect(map_ip4_to_ip6(&actual, &mapped4) == 0 && IN6_ARE_ADDR_EQUAL(&actual, &client6),
           "New lease survives cache flush");
    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open changed dynamic-pool conf");
    fputs("tun-device nat64\n"
          "ipv4-addr 192.0.2.1\n"
          "ipv6-addr 2001:db8::1\n"
          "prefix 64:ff9b::/96\n"
          "dynamic-pool 192.0.2.64/26\n", fd);
    fclose(fd);
    getenv_case = 1;
    expect(config_reload(conffile) == 0, "Reload with new dynamic-pool CIDR succeeds");
    expectl(getenv_case, 0, "Dynamic reload Getenv Called");
    dynamic_get_stats(&mapped_cnt, &dormant_cnt, &free_cnt);
    expectl(mapped_cnt, 0, "Old dynamic leases freed on pool change");
    expectl(free_cnt, 63, "New /26 pool initialized");

    unlink(conffile);
    config_free();
    free(cache_storage);
    free(gcfg.hash_table4);
    free(gcfg.hash_table6);
    gcfg.hash_table4 = gcfg.hash_table6 = NULL;
    pthread_mutex_destroy(&gcfg.cache_mutex);
    pthread_mutex_destroy(&gcfg.map_mutex);
}

static void test_ipv6_addr_with_shorter_eam(void) {
    char conffile[] = "/tmp/tayga_unit_shorter_eam.conf";
    FILE *fd;

    printf("TEST CASES FOR AUTO IPV6-ADDR WITH SHORTER EAM\n");

    config_init();
    pthread_mutex_init(&gcfg.map_mutex, NULL);
    pthread_mutex_init(&gcfg.cache_mutex, NULL);

    fd = fopen(conffile, "w");
    expect(fd != NULL, "Open shorter EAM conf");
    fputs("tun-device nat64\n"
          "ipv4-addr 192.0.2.1\n"
          "prefix 3fff:6464::/96\n"
          "map 10.0.0.0/24 2001:db8:beef:0:cafe::/80\n", fd);
    fclose(fd);

    getenv_case = 1;
    expect(config_read(conffile) == 0, "Read shorter EAM without ipv6-addr");
    expect(config_validate() == 0, "Validate shorter EAM synthesizes ipv6-addr from /96 prefix");
    expectl(getenv_case, 0, "Shorter EAM Getenv Called");

    struct in6_addr exp_local, got6, exp6;
    struct in_addr a4;
    expect(inet_pton(AF_INET6, "3fff:6464::c000:201", &exp_local) == 1, "Parse expected local_addr6");
    expect(IN6_ARE_ADDR_EQUAL(&gcfg.local_addr6, &exp_local),
           "Synthesized local_addr6 uses /96 RFC 6052 prefix before shorter /80 EAM");

    expect(inet_pton(AF_INET, "10.0.0.42", &a4) == 1, "Parse EAM IPv4 test address");
    expect(map_ip4_to_ip6(&got6, &a4) == 0, "Map 10.0.0.42 through /80 EAM");
    expect(inet_pton(AF_INET6, "2001:db8:beef:0:cafe:2a00::", &exp6) == 1, "Parse expected /80 EAM IPv6");
    expect(IN6_ARE_ADDR_EQUAL(&got6, &exp6), "Mapped /80 EAM IPv6 matches expected suffix");

    unlink(conffile);
    config_free();
    pthread_mutex_destroy(&gcfg.cache_mutex);
    pthread_mutex_destroy(&gcfg.map_mutex);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    /* Test function or config_init */
    test_config_init();

    /* Test function for config_read */
    test_config_read();
    test_tun_prefix_parse();
#ifdef __linux__
    test_worker_affinity_list();
#endif
    test_hash_bits_derivation();
    test_extra_directives();

    /* Test function for config_validate */
    test_config_validate();
    test_config_reload();
    test_config_reload_dynamic_pool(0);
    test_config_reload_dynamic_pool(1);
    test_external_reload();
    test_ipv6_addr_with_shorter_eam();

    /* Clean up all configuration allocations before exit */
    config_free();

    /* Return final status */
    return overall();
}
