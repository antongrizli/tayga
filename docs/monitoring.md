# Verify traffic and collect metrics

[User guide](README.md) · [MikroTik](mikrotik.md) · [Configuration](configuration.md) · [Containers](container/README.md)

## Check the data path

1. Read the current snapshot using the commands below. Check `state` and `generated_at`. A stopped process can leave its last snapshot on disk.
2. Generate traffic from an intended client. For CLAT run `curl -4 -I https://example.com` and confirm the gateway selected CLAT. For NAT64 query `dig AAAA ipv4only.arpa` through your DNS64 resolver, then connect with `curl -6` to a known IPv4-only HTTP service under your control. For SIIT use the mapped address from the opposite network.
3. Wait at least five seconds and read again. CLAT requests increment IPv4 RX and IPv6 TX, while NAT64 requests increment IPv6 RX and IPv4 TX. Look for corresponding replies. A dual-stack website can take a native path and leave the counters unchanged.

## Read JSON on v0.9.16 and v0.9.17

The default path is `/run/tayga-status.json`. Use the actual runtime directory or `TAYGA_STATUS_FILE` override. OpenWrt procd uses `/var/run/tayga-managed` for runtime files. On managed systems start with `sudo tayga-ctl status` and `sudo tayga-ctl test`.

```sh
# Linux or FreeBSD with jq
jq '{state,generated_at,uptime_sec,tun_device,pref64,pref64_source,
     offload_effective,workers_synced,traffic,tx_failed_frames,dynamic_pool}' \
  /run/tayga-status.json

# Docker. The pipe runs jq on the host.
docker exec tayga cat /run/tayga-status.json | jq '.traffic'
docker exec tayga tayga-status
docker exec tayga /usr/local/sbin/diagnose.sh
```

On **RouterOS** run `/container/print detail`, find the running TAYGA instance and replace `0` in `/container/shell 0` with its number. Inside the container:

```sh
tayga-status
tayga-status --json
cat /run/tayga-status.json
/usr/local/sbin/diagnose.sh
```

Back in RouterOS Terminal run `/import file-name=usb1/telekom-xlat/scripts/routeros-verify.rsc`. Compare the active route, probes and firewall counters with the daemon view. RouterOS interface bytes include traffic outside the TUN. For continuous collection on a router, use a dedicated shared directory and an authorized collector with read-only access. Avoid writing snapshots every five seconds to internal flash.

## Export Prometheus metrics

Available since v0.9.17. Check `tayga --help 2>&1 | grep -- --metrics-file`. The signed **v0.9.16 binary lacks this flag**. Use JSON with that release. A supporting daemon writes a text file and opens no HTTP port.

1. Choose a directory writable by the final daemon user and readable by the [node_exporter textfile collector](https://github.com/prometheus/node_exporter#textfile-collector). Use a dedicated directory and a different basename for each instance. For a container, mount the directory so atomic file replacements remain visible.
2. Add `--metrics-file /var/lib/node_exporter/textfile_collector/tayga.prom` to the existing start command **or** set `TAYGA_METRICS_FILE` to that path in the service or container environment. Restart the owner. Do not start a second process on the same TUN.
3. Set `--collector.textfile.directory=/var/lib/node_exporter/textfile_collector` on node_exporter. Configure Prometheus to scrape that exporter over your management network. If using the default local port, check:

```sh
head /var/lib/node_exporter/textfile_collector/tayga.prom
curl -fsS http://127.0.0.1:9100/metrics | grep '^tayga_'
```

The daemon publishes about every five seconds, on SIGUSR2 and at shutdown. Use separate absolute status and metrics paths (up to 767 bytes each). Check directory access after chroot and privilege drop. Keep only the current instance's file for each label set in a scrape target to avoid duplicate series.

### Dashboard queries

| Question | PromQL |
|---|---|
| Input bits per second per instance and family | `8 * sum by (instance, family) (rate(tayga_rx_bytes_total[5m]))` |
| Drops per second | `rate(tayga_dropped_packets_total[5m])` |
| Which TUN writes failed? | `sum by (instance, reason) (increase(tayga_tx_failures_total[5m]))` |
| How much pool space remains? | `tayga_dynamic_pool_free_addresses` |
| Are packets concentrated on one worker? | `sum by (instance, worker) (rate(tayga_worker_rx_packets_total[5m]))` |
| Has the collector seen a fresh file? | `time() - node_textfile_mtime_seconds{file=~".*tayga[.]prom"}` |

Alert on stale **and** missing files when the profile should be active. A healthy exporter can still serve old values. `tayga_uptime_seconds` resets at restart. Use rates for counters and instantaneous values for gauges. Check `tayga_info` for effective offload and steering.

The [exporter](../src/stats_exporter.c) also reports TX bytes and packets, dropped bytes, self, ICMP and error packets, GSO aggregates, software segmentation, dropped segments and active or dormant pool mappings. TUN frames can represent multiple wire packets. TX failures already contribute to errors and drops. Summing all three overcounts loss. `workers_synced=false` means some slots missed the snapshot deadline. Inspect `unacknowledged_worker_slots` and retry.

## Troubleshooting

| Symptom | Check first |
|---|---|
| No status file | Check the service log, TUN access, actual runtime path, write permissions and container namespace. In RouterOS `DIRECT` mode the translator may be stopped intentionally. |
| A records resolve but IPv4 fails | Check the winning route, source NAT, discovered PREF64 and upstream translator. [Trace the mobile path](mikrotik.md#check-the-uplink). |
| Requests arrive, replies do not | Check upstream routing, pool or mapped /128 return route, firewall order and masquerade counters. |
| DNS64 returns no synthetic address | Test an A-only name. Check client resolver choice, ACLs, TCP and UDP port 53, clock, DNSSEC and prefix agreement. |
| Small requests work, large transfers stall | Check Packet Too Big and Fragmentation Needed messages, MTU and MSS. Retry with `offlink-mtu 1280`. |
| Throughput falls or CPU rises | Compare `offload_mode` with `offload_effective` and `offload_fallback_reason`. Check per-worker load and `tx_enobufs`. Change one parameter at a time using [throughput diagnostics](performance/throughput-diagnostics.md). |
| New NAT64 clients fail | Compare active and dormant mappings with free addresses. Check pool size and persistent state. CLAT with a static map needs no pool. |

When reporting an issue include the build revision, platform, mode, sanitized configuration, selected routes and two timed snapshots. Redact client addresses, identifiers and credentials before sharing logs.
