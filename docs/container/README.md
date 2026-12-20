# Run TAYGA in a Linux container

[User guide](../README.md) · [RouterOS walkthrough](../mikrotik.md) · [Daemon configuration](../configuration.md) · [Monitoring](../monitoring.md)

The unified image starts CLAT by default. `tayga-clat` and `tayga-nat64` select their respective profiles. All three use the same [entrypoint](../../container/rootfs/usr/local/sbin/entrypoint.sh). Set `MODE` explicitly in automation.

## Obtain an image

For Linux amd64, arm64 or armv7 choose one method. Use [verified release artifacts](../install.md#verify-the-download) and pin a digest in production.

```sh
# Registry
docker pull ghcr.io/antongrizli/tayga:v0.9.17

# Offline ARM64 example. Use the image name printed by docker load.
docker load -i tayga-arm64.tar

# Source build, from the repository root
docker build -f container/Containerfile --target production -t tayga:local .
```

Offline archives use `tayga-ARCH.tar`, `tayga-clat-ARCH.tar` or `tayga-nat64-ARCH.tar`. Build targets are `production`, `clat` and `nat64`. The repository-root `.dockerignore` controls the build context.

## Start a NAT64 lab

Use a Linux Docker host with `/dev/net/tun` and unused subnets. The example creates an isolated network namespace with a dual-stack bridge. Choose different subnets if these overlap. Keep the default route changes inside the container. Avoid host networking.

```sh
image=ghcr.io/antongrizli/tayga:v0.9.17
docker network create --ipv6 --subnet 172.30.64.0/24 --subnet fd42:64::/64 tayga-net
docker run -d --name tayga --network tayga-net \
  --ip 172.30.64.2 --ip6 fd42:64::2 \
  --device /dev/net/tun --cap-add NET_ADMIN \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v tayga-data:/var/lib/tayga -e MODE=nat64 \
  -e DNS64_ALLOW_CIDRS=fd42:64::/64,::1/128 "$image"
docker logs tayga
docker exec tayga /usr/local/sbin/diagnose.sh
```

For clients on the bridge, route `64:ff9b::/96` via `fd42:64::2` and use that address as DNS64. On the IPv4 gateway route `192.168.240.0/20` via `172.30.64.2`. Permit forwarding and masquerade the pool on the IPv4 exit if private. Docker's default bridge NAT may only cover the bridge subnet. Keep DNS restricted to trusted clients. Verify [traffic in both directions](../monitoring.md). Remove any lab routes and rules you added, then `docker rm -f tayga` and `docker network rm tayga-net`. The named volume retains leases.

For **CLAT**, use the same network and permissions with `-e MODE=clat -e ROUTER4=172.30.64.1 -e FALLBACK_TO_WELL_KNOWN_PREFIX=false` instead of NAT64 variables. Supply the actual upstream PREF64 or DNS64 resolver. The gateway must forward selected IPv4 traffic to `172.30.64.2` with source translated to `192.0.0.1`, route `fd9b:64:1:ff::10/128` back via `fd42:64::2` and provide a routable IPv6 source on the uplink. The container replaces its own IPv4 default route. A generic Docker bridge cannot supply an upstream NAT64 service by itself.

## Environment reference

Change environment values at the container manager and recreate the container. Edits to generated files disappear at startup. For a fully custom SIIT or static configuration, override the entrypoint and supply your own network setup and `/usr/sbin/tayga -n -c FILE`. The profile wrappers accept the options below.

| Both profiles | Default | Meaning |
|---|---|---|
| `MODE` | `clat` in production | `clat`, `nat64` or one-shot `diagnose` |
| `TAYGA_WORKERS` | `3` | Additional workers. Use 0–63 for portability across wrappers. |
| `TAYGA_OFFLOAD` | `auto` | `auto`, `off`, `tcp` or `udp` |
| `TAYGA_OFFLINK_MTU` | `1280` | Fragmentation threshold. CLAT wrapper accepts 1280–1500. |
| `TAYGA_RUNTIME_DIR` | `/run` | Private writable runtime directory. The scripts change its group and permissions. |
| `TAYGA_STATUS_FILE` | Runtime directory + `/tayga-status.json` | Absolute status destination |
| `TAYGA_METRICS_FILE` | Unset | **Since v0.9.17.** Absolute Prometheus destination. Mount a writable directory to share with a collector. |

### CLAT

[Launcher](../../container/rootfs/usr/local/sbin/clat-start.sh) · Generated file `/run/clat.conf`

| Variable | Default | Meaning |
|---|---|---|
| `PREF64` | `auto` | Explicit IPv6 prefix or discovery via RA, then DNS64 |
| `CLAT_DISCOVERY` | `auto` | `dns64` skips RA. RA needs raw socket access and visible advertisements. |
| `UPLINK_IFACE` | IPv6 default interface | Interface for RA discovery |
| `UPLINK_DNS64` | `DNS64_SERVER` or automatic | One resolver IP for prefix discovery |
| `FALLBACK_TO_WELL_KNOWN_PREFIX` | `true` | Try `64:ff9b::/96` when discovery fails. Set `false` to stop instead. |
| `ALLOW_PUBLIC_NAT64_FALLBACK` | `false` in v0.9.17 | Explicitly allow third-party fallback discovery in v0.9.17. v0.9.16 may try public gateways after local discovery fails. Set a confirmed explicit `PREF64` to skip discovery. |
| `ROUTER4` | `172.31.64.1` | Adjacent gateway for the client return route |
| `CLAT_UPLINK_IF` | Auto | Override the interface used to reach `ROUTER4` |
| `CLAT_V4_CLIENT`, `CLAT_V6_CLIENT` | `192.0.0.1`, `fd9b:64:1:ff::10` | Static source mapping |
| `CLAT_V4_TAYGA`, `CLAT_V6_TAYGA` | `192.0.0.2`, `fd9b:64:1:ff::11` | Daemon ICMP addresses |
| `CLAT_V4_HOST`, `CLAT_V6_HOST` | `192.0.0.3`, `fd9b:64:1:ff::12` | Host side of the TUN |
| `TAYGA_STEERING` | Unset (kernel) | Use `kernel` or experimental `flows`. The wrapper also recognizes `groups` but the daemon rejects it. |
| `CLAT_WORKER_AFFINITY` | Unset (off) | `on`, `off` or an allowed CPU list |

Legacy aliases `CLAT_WORKERS`, `CLAT_OFFLOAD`, `CLAT_OFFLINK_MTU` and `CLAT_STEERING` correspond to the same `TAYGA_` suffixes. Conflicting values abort startup.

### NAT64 and DNS64

[Launcher](../../container/rootfs/usr/local/sbin/nat64-start.sh) · Generated files `/run/tayga.conf` and `/run/unbound.conf`

| Variable | Default | Meaning |
|---|---|---|
| `TAYGA_PREF64` | `64:ff9b::/96` | Translation and DNS synthesis prefix |
| `TAYGA_POOL4` | `192.168.240.0/20` | Dynamic address pool. Route it back to this container. |
| `TAYGA_ADDR4`, `TAYGA_ADDR6` | `192.168.240.1`, `fc68::2` | Translator ICMP addresses |
| `TAYGA_DATA_DIR` | `/var/lib/tayga` | Persistent directory for leases. Use a dedicated volume. |
| `TAYGA_WKPF_STRICT` | `true` in v0.9.17 | Accepts `true/false` or `yes/no`. v0.9.16 hardcodes `false`. Restrict access to private destinations at the firewall. |
| `ENABLE_DNS64` | `yes` | `yes` or `true` runs Unbound. Set `no` when another resolver provides DNS64. |
| `DNS64_UPSTREAM` | `1.1.1.1,8.8.8.8` | Comma-separated forwarding resolver IPs |
| `DNS64_ALLOW_CIDRS` | Loopback, RFC 1918, ULA and link-local ranges | Space- or comma-separated client networks. Explicitly include trusted global IPv6 LAN prefixes. |
| `DNS64_DNSSEC` | `validate` | `off` disables validation. Check time and trust anchor before changing it. |
| `DNS64_TRUST_ANCHOR_FILE` | `/usr/share/dnssec-root/trusted-key.key` | Readable Unbound root trust anchor |

DNS64 synthesis changes answers. A client doing its own DNSSEC validation may need local synthesis. A client using independent encrypted DNS may bypass the configured resolver.
