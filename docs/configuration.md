# Configure TAYGA

[User guide](README.md) · [Install](install.md) · [Container settings](container/README.md) · [Monitoring](monitoring.md)

Pick one owner for each TUN. Managed installations use [profile options](#managed-profile-options). Containers generate files at startup. For a standalone daemon, edit `tayga.conf` directly.

## Manual Linux setup

This lab demonstrates NAT64 inside an isolated Linux network namespace. It tests the local TUN and translator without replacing your default route. Save the block as `nat64.conf`. Use an unused private IPv4 pool and a prefix routed to your gateway in production.

```ini
tun-device nat64
ipv4-addr 192.168.240.1
ipv6-addr fd64::2
prefix 64:ff9b::/96
dynamic-pool 192.168.240.0/20
workers 0
tun-up yes
tun-ip fd64::1/128
tun-ip 192.0.2.1/32
tun-route 64:ff9b::/96
tun-route 192.168.240.0/20
tun-route fd64::2/128
```

Run each step after the previous one succeeds. Use a fresh namespace name and a dedicated runtime directory. Use the same binary for validation and startup.

```sh
tayga --check-config -c "$PWD/nat64.conf"
sudo ip netns add tayga-lab
sudo ip -n tayga-lab link set lo up
sudo mkdir /run/tayga-lab
sudo ip netns exec tayga-lab tayga -d -c "$PWD/nat64.conf" --runtime-dir /run/tayga-lab
```

In a second terminal try `sudo ip netns exec tayga-lab ping -c 2 192.168.240.1`. Look for replies from the translator. Check `/run/tayga-lab/tayga-status.json`. Stop the foreground process with Ctrl+C and run `sudo ip netns del tayga-lab`. Remove the lab runtime directory after reviewing its contents.

**For real clients** enable IPv4 and IPv6 forwarding on the gateway, route the NAT64 prefix from the LAN to the gateway and the IPv4 pool back through the TUN. Masquerade a private pool on the IPv4 exit. Permit only intended clients and return traffic, including ICMP errors. Point clients to a DNS64 resolver with the same prefix. Test an IPv4-only destination from the client. A successful local ping tests only the translator.

### CLAT

```ini
tun-device clat
ipv4-addr 192.0.0.2
ipv6-addr 2001:db8:abcd::65
map 192.0.0.1 2001:db8:abcd::64
prefix 64:ff9b::/96
```

Replace the example IPv6 addresses with assigned addresses and the prefix with the operator's PREF64. Route selected IPv4 traffic into `clat` with source `192.0.0.1`, using NAT44 for multiple clients. Route replies to the mapped IPv6 /128 back into the TUN. Keep the provider prefix reachable via the IPv6 uplink. See [routed, proxy NDP and masquerade examples](clat/README.md).

### SIIT

```ini
tun-device siit
ipv4-addr 192.0.2.1
ipv6-addr 2001:db8:1::1
prefix 2001:db8:64::/96
map 192.0.2.10 2001:db8:2::10
```

Route `192.0.2.10/32` from the IPv4 side and `2001:db8:64::/96` from the IPv6 side into the TUN. The mapped server `2001:db8:2::10` must be reachable over native IPv6. Test both directions. Replace documentation addresses before deployment. See [SIIT topologies](siit/README.md).

## Daemon directives

Use one directive per line, whitespace between arguments and `#` for comments. Use one occurrence unless marked repeatable. For booleans use `yes` or `no`. These are daemon defaults. Generated profiles can override them.

| Directive | Value and behavior |
|---|---|
| `tun-device` | Required interface name. Use `tunN` on FreeBSD. |
| `ipv4-addr` | Required local ICMPv4 source and echo address. Reserved from any dynamic pool. |
| `ipv6-addr` | Local ICMPv6 source and echo address. Required without a prefix or when strict well-known prefix rules prevent derivation. Otherwise derived from `ipv4-addr`. Keep explicit addresses outside the translation prefix. |
| `prefix` | RFC 6052 IPv6 network with /32, /40, /48, /56, /64 or /96. Omit for explicit mappings only. |
| `wkpf-strict` | Default `yes`. Reject non-global IPv4 embedded in `64:ff9b::/96`. Prefer a network-specific prefix for private destinations. |
| `map` | Repeatable `IPv4[/len] IPv6[/len]`, default /32 and /128. Start with aligned networks and enough IPv6 suffix space. Static overlaps use longest-prefix matching. Keep mappings outside the translation prefix. |
| `map-file` | Optional file of `map` lines, absolute or relative to `data-dir`. Must remain readable after privilege changes. |
| `dynamic-pool` | Optional IPv4 network through /31. Allocates one address per unmapped IPv6 host. The lowest address is reserved. Allow for static reservations. |
| `data-dir` | Absolute writable path for `dynamic.map` and optional chroot. Falls back to `STATE_DIRECTORY`, otherwise leases are volatile. |
| `runtime-dir` | Existing runtime directory for the TUN lock and status, default `/run`. Use the same lock directory for a given device. |
| `icmp-v4-pool` | **Since v0.9.17.** Optional IPv4 /1–/32 for untranslatable ICMPv6 error sources (RFC 6791). Otherwise uses `ipv4-addr`. |
| `icmp-rate-limit` | Generated errors per second, default 1000. Separate path MTU budget. `0` or `unlimited` disables limiting. |
| `udp-cksum-mode` | Zero-checksum UDP handling. `drop` (default), `calc` to compute, `fwd` to pass through with interoperability risks. |
| `flow-label` | `zero` (default) or `compute` for flow-based IPv6 load distribution. |
| `offlink-mtu` | 1280–65535 bytes, default 1280. IPv4-to-IPv6 fragmentation threshold subject to DF. Raise only after path testing. |
| `strict-frag-hdr` | Deprecated compatibility setting. Omit it. |
| `log` | Space-separated `drop reject icmp self dyn` for drops, rejections, ICMP, local traffic and lease events. No packet categories by default. |
| `cache-size` | 0–4194304 entries, default 8192. Static-only configurations bypass the cache. |
| `hash-bits` | 4–24. Bucket count is two to this power. Automatically sized from the cache, normally 14. |
| `tun-up` | Linux. Default `no`. Set `yes` to raise the interface during startup. |
| `tun-ip` | Linux, repeatable. Host-side address with prefix length. Keep distinct from daemon addresses. |
| `tun-route` | Linux, repeatable. Destination network via TUN. A default route affects the entire namespace. |
| `workers` | Multiqueue Linux builds accept 0–64 additional workers. Omit for online CPU count capped at 64. Zero keeps just the main loop. |
| `worker-affinity` | Linux. `off` (default), `on` to cycle allowed CPUs or a list such as `2-3,6`. Measure before pinning. |
| `tun-offload` | `auto` (default) negotiates UDP plus TCP, TCP alone or ordinary packets. `off` disables it. `tcp` and `udp` require support. FreeBSD uses ordinary TUN with auto. |
| `tun-steering` | `kernel` (default) or experimental Linux `flows` for eBPF steering on a fresh disposable multiqueue TUN. |

For changes validate the **whole** file with `tayga --check-config -c FILE`. It checks syntax and mappings. It cannot prove route reachability or TUN availability. For a running standalone daemon use SIGHUP for map updates and verify the logs. In v0.9.17, a failed transaction retains the previous mappings. Restart for device, worker or launch setting changes. See [reload semantics](man/tayga.conf.5.md#map-file-reload-transactions).

## Command line

| Flags | Purpose |
|---|---|
| `-h, --help`, `-c, --config FILE` | Show supported flags or select the file explicitly. |
| `--check-config`, `--check-offload` | Separate validation and kernel capability checks. |
| `--mktun`, `--rmtun` | Create or remove a persistent TUN. Stop its owner before removal. |
| `-d, --debug`, `-n, --nodetach` | Debug in foreground with stdout, or run under a supervisor. |
| `--syslog`, `--stdout`, `--journal` | Select logging destination. Default syslog. |
| `-u, --user USER`, `-g, --group GROUP`, `-r, --chroot`, `-p, --pidfile FILE` | Drop privileges, confine to data directory or record PID. Check paths as the final user. |
| `--tun-offload MODE`, `--tun-steering MODE` | Override matching file options. |
| `--dispatch kernel/flows` | Default kernel. Experimental Linux flows needs 1–8 workers, kernel steering and static inline maps. |
| `--packet-io sync/uring` | Default sync. Experimental Linux uring TX requires a `WITH_URING=1` build and at most eight workers. |
| `--runtime-dir DIR`, `--status-file FILE`, `--metrics-file FILE` | Override `TAYGA_RUNTIME_DIR`, `TAYGA_STATUS_FILE`, `TAYGA_METRICS_FILE` respectively. Metrics require v0.9.17 or newer. See [monitoring](monitoring.md). |

## Managed profile options

Use `--name=value` with the [installer](install.md#managed-installer). The [profile generator](../packaging/installer/configure.sh) also accepts `--output=FILE`, and `--generate-ula` or `--print-ula` to generate a ULA. These settings belong to the wrapper.

| Options | Selection |
|---|---|
| `--mode`, `--pref64` | `nat64`, `clat` or `siit`. Default prefix `64:ff9b::/96`. CLAT also accepts `auto` for discovery or `public` for explicit third-party discovery. |
| `--pool4`, `--tayga-ipv4`, `--tayga-ipv6`, `--tun-ipv6` | Pool `192.168.240.0/20`, ICMP sources `192.168.240.1` (`192.0.0.2` for CLAT) and `fd64::2`, host TUN source `fd64::1`. Change together to avoid conflicts. |
| `--clat-ipv6`, `--clat-address-mode`, `--nat66-address` | Mapped client IPv6. Use `routed` (default), `proxy-ndp` for on-link addresses or `nat66` with ULA addresses and an existing WAN source. |
| `--dns64-server`, `--host-dns` | CLAT discovery resolver and host DNS policy. `keep` preserves settings. `public`, `public-nm`, `public-resolvconf` and `public-file` change resolver management. |
| `--map-ipv4`, `--map-ipv6` | SIIT address or network pair. |
| `--dns64`, `--dns64-listen`, `--dns64-allow`, `--dns64-upstream`, `--dns64-dnssec` | NAT64 resolver defaults to `no`, `::1`, `::1/128`, `1.1.1.1` and `validate`. Set `yes` and specify trusted LAN scope to serve clients. `off` disables validation. |
| `--mtu`, `--workers`, `--offload` | Defaults 1400, `auto` and `auto`. Explicit worker range 0–63. |
| `--firewall`, `--watchdog-seconds` | Linux `auto`, `iptables`, `nft` or [firewalld](dev/firewalld-adaptation.md). FreeBSD `pf`. Installer rollback deadline 30–600 seconds, default 120. |

## Discover the upstream prefix

On a CLAT host with the helper installed, replace `eth0` with the uplink and `RESOLVER_IP` with the provider DNS address. Router advertisements are link-local. A container behind a bridge may see different advertisements from the WAN.

```sh
pref64-discover -i eth0 --ra-only -t 5 --json
pref64-discover -s RESOLVER_IP -d ipv4only.arpa --json -v
```

- `-i` tries router advertisements first. `--ra-only` disables the DNS step and `--no-ra` skips advertisements. Receiving raw ICMPv6 may require additional privileges.
- `-s` selects a resolver, `-d` the discovery name and `-t` the timeout in seconds (default 3). `-c` or `--check` tests an IPv6 address directly. `--json` emits structured output and `-v` prints diagnostics to stderr.
- `-p` or `--public` probes third-party gateways. **v0.9.16 can fall back to public gateways automatically** if discovery fails. In v0.9.17 this requires `--allow-public-fallback`. Selecting a third-party translator changes who handles traffic. To require a known provider, set the verified prefix explicitly.
- `--supervise-ra` is used by managed launchers for renewal. See the [CLAT lifecycle](clat/README.md) before combining it with a network controller. Check `pref64-discover --help` on your build.
