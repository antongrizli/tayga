/* Exercise the daemon's real signal, worker and persistence paths with a pipe
 * standing in for a TUN queue. The final lease completes during shutdown. */
#define main daemon_main
#define tun_setup fixture_setup
#define tun_read_packet fixture_read
#include "../../src/tayga.c"
#undef main
#include <assert.h>
#include <sys/wait.h>

static int queue[2];
static int reject_reload;

static void write_map(const char *text)
{
    FILE *f = fopen("test.map", "w");
    assert(f && fputs(text, f) >= 0 && fclose(f) == 0);
}

int fixture_setup(int create, int remove_device)
{
    (void)create;
    (void)remove_device;
    assert(pipe(queue) == 0);
    if (!gcfg.workers) {
        /* Both descriptors will be readable on the first poll. */
        gcfg.tun_fd = queue[0];
        write_map(reject_reload ? "map broken\n" : "map 192.0.2.9 2001:db8::99\n");
        raise(SIGHUP);
        raise(SIGUSR2);
        raise(SIGTERM);
    } else {
        assert(gcfg.workers == 1);
        gcfg.tun_fd = -1;
        gcfg.tun_fd_addl[0] = queue[0];
    }
    assert(write(queue[1], "x", 1) == 1);
    return 0;
}

int fixture_read(uint8_t *buf, int fd)
{
    assert(gcfg.workers && "main loop read a queued packet after SIGTERM");
    assert(read(fd, buf, 1) == 1);
    raise(SIGTERM);
    while (!atomic_load(&g_shutdown))
        usleep(1000);
    struct in6_addr client;
    struct in_addr assigned;
    assert(inet_pton(AF_INET6, "2001:db8::1234", &client) == 1);
    assert(map_ip6_to_ip4(&assigned, &client, 1) == 0);
    return TUN_READ_WOULDBLOCK;
}

/* Isolate getopt, signal handlers and global daemon state between runs. */
static void run_daemon(int expected, char **args, const char *expected_client)
{
    int status;
    fflush(NULL);
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        int argc = 0;
        while (args[argc]) ++argc;
        alarm(15);
        int rc = daemon_main(argc, args);
        if (!rc && expected_client) {
            struct in_addr ip;
            struct in6_addr actual, want;
            inet_pton(AF_INET, "192.0.2.9", &ip);
            inet_pton(AF_INET6, expected_client, &want);
            assert(map_ip4_to_ip6(&actual, &ip) == 0 && IN6_ARE_ADDR_EQUAL(&actual, &want));
        }
        config_free();
        exit(rc);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

static void test_daemon_config(char *dir)
{
    FILE *f = fopen("reload.conf", "w");
    assert(f);
    fprintf(f, "tun-device test0\nworkers 0\ncache-size 0\nipv4-addr 192.0.2.1\n"
            "ipv6-addr 2001:db8::1\nprefix 64:ff9b::/96\n"
            "map-file test.map\ndata-dir %s\n", dir);
    assert(fclose(f) == 0);
    char status[256], metrics[256], alias[256];
    snprintf(status, sizeof(status), "%s/status", dir);
    snprintf(metrics, sizeof(metrics), "%s/metrics", dir);
    snprintf(alias, sizeof(alias), "%s/sub/../status", dir);
    char *start[] = {"tayga", "-n", "--stdout", "-c", "reload.conf", "--runtime-dir", dir,
                     "--status-file", status, "--metrics-file", metrics, "-p", "daemon.pid", NULL};
    for (reject_reload = 0; reject_reload <= 1; ++reject_reload) {
        write_map("map 192.0.2.9 2001:db8::9\n");
        run_daemon(0, start, reject_reload ? "2001:db8::9" : "2001:db8::99");
        assert(unlink("daemon.pid") == 0);
        unlink(status);
        unlink(metrics);
    }

    /* A validated map must not trigger device setup or publish runtime files. */
    write_map("map 192.0.2.9 2001:db8::9\n");
    #define CHECK_CONFIG(rc, ...) run_daemon(rc, (char *[]) { "tayga", "--check-config", \
        "-c", "reload.conf", __VA_ARGS__, NULL }, NULL)
    CHECK_CONFIG(0, "--runtime-dir", dir, "--status-file", status, "--metrics-file", metrics,
                 "--tun-steering", "kernel", "--dispatch", "kernel", "--packet-io", "sync");
    assert(access(status, F_OK) && access(metrics, F_OK));
    CHECK_CONFIG(1, "--status-file", status, "--metrics-file", alias);
    CHECK_CONFIG(1, "--runtime-dir", "relative");
    CHECK_CONFIG(1, "--metrics-file", "relative");
    CHECK_CONFIG(1, "--status-file", "relative");
    CHECK_CONFIG(1, "--mktun");
    CHECK_CONFIG(1, "--rmtun");
    CHECK_CONFIG(1, "--check-offload");
    CHECK_CONFIG(1, "--tun-offload", "unknown");
    CHECK_CONFIG(1, "--tun-steering", "unknown");
    CHECK_CONFIG(1, "--dispatch", "unknown");
    CHECK_CONFIG(1, "--packet-io", "unknown");
    CHECK_CONFIG(0, "--tun-offload", "auto");
    CHECK_CONFIG(0, "--tun-offload", "off");
    CHECK_CONFIG(0, "--tun-offload", "udp");
    CHECK_CONFIG(0, "--tun-offload", "tcp");
    unlink("test.map");
    CHECK_CONFIG(1, "--stdout");
    #undef CHECK_CONFIG
    unlink("reload.conf");
}

int main(void)
{
    char dir[] = "/tmp/tayga-shutdown-XXXXXX";
    assert(mkdtemp(dir) && chdir(dir) == 0);
    test_daemon_config(dir);
    FILE *f = fopen("shutdown.conf", "w");
    assert(f);
    fprintf(f, "tun-device test0\nworkers 1\ncache-size 0\nipv4-addr 192.0.2.1\n"
            "ipv6-addr 2001:db8::1\nprefix 64:ff9b::/96\n"
            "dynamic-pool 192.0.2.128/25\ndata-dir %s\n", dir);
    assert(fclose(f) == 0);
    char *args[] = {"tayga", "-d", "-c", "shutdown.conf", "--runtime-dir", dir, NULL};
    alarm(15);
    assert(daemon_main(6, args) == 0);
    alarm(0);
    f = fopen("dynamic.map", "r");
    assert(f);
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f))
        if (strstr(line, "\t2001:db8::1234\t")) found++;
    fclose(f);
    assert(found == 1);
    close(queue[0]);
    close(queue[1]);
    unlink("tayga-status.json");
    unlink("shutdown.conf");
    unlink("dynamic.map");
    config_free();
    assert(chdir("/") == 0 && rmdir(dir) == 0);
    puts("PASS: shutdown persisted the last in-flight lease");
    return 0;
}
