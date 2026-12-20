# IPv4 over an IPv6 mobile uplink on MikroTik

[User guide](README.md) · [Installation](install.md) · [Container settings](container/README.md) · [Monitoring](monitoring.md)

A Chateau 5G ax can have working IPv6 on LTE while an IPv4-only camera, game or app on the LAN cannot open a connection. An IPv6 APN such as `internet.v6.telekom` is a reason to check the uplink. The APN name alone doesn't establish what the operator provides. Even a private WAN IPv4 address can provide working outbound IPv4.

## Check the uplink

In RouterOS Terminal, run these read-only checks **before** installing. If a translator or VPN is already active, check which route wins before attributing success to LTE.

```routeros
/ip/address/print where interface=lte1
/ip/route/print detail where dst-address=0.0.0.0/0
/ipv6/route/print detail where dst-address=::/0
:put [:resolve "example.com" type=ipv4]
/ping 1.1.1.1 count=3
/ping 2606:4700:4700::1111 count=3
```

From a LAN computer, compare `curl -4 -I https://example.com` and `curl -6 -I https://example.com`. An HTTP response confirms a connection. A failed ping alone is inconclusive because ICMP can be filtered.

| Observation | Next step |
|---|---|
| Both connections work directly | Keep native service. CLAT can sit in standby for an uplink change. |
| A record resolves, IPv4 fails and IPv6 works | Check for upstream NAT64. DNS supplied an address but the client still needs an IPv4 path. |
| IPv4 by address works, names fail | Fix resolver reachability or DNS configuration first. |
| IPv6 also fails | Restore the WAN session, IPv6 address and default route before trying CLAT. |

On a host using the **operator's DNS64 resolver**, run `dig AAAA ipv4only.arpa +short`. For example, `64:ff9b::c000:aa` embeds `192.0.0.170` in `64:ff9b::/96`. For other lengths use `pref64-discover -s RESOLVER_IP`. A router advertisement can also supply PREF64. A missing DNS answer doesn't rule that out. Verify the discovered service with actual traffic. For the example /96 only, try `ping -6 64:ff9b::101:101` from Linux. A fallback prefix in the logs is only a guess.

## Follow one connection

```mermaid
flowchart LR
  A["IPv4 LAN client"] -->|IPv4| B["RouterOS NAT44"]
  B -->|"192.0.0.1"| C["TAYGA CLAT"]
  C -->|"IPv6 via RouterOS"| D["Operator NAT64"]
  D -->|IPv4| E["IPv4 server"]
```

RouterOS shares a single mapped IPv4 source across LAN clients. TAYGA maps it to IPv6 and embeds the destination in the operator's prefix. RouterOS masquerades the container's private IPv6 source on the WAN. The provider translator (PLAT) makes the final IPv4 connection. Replies follow the reverse path. This is [464XLAT](https://www.rfc-editor.org/rfc/rfc6877.html). Ordinary IPv6 traffic bypasses CLAT.

Without a reachable PLAT you need another IPv4 exit, such as a dual-stack APN or a remote gateway. Local NAT64 on the same IPv6-only WAN cannot supply it. Translation also cannot improve radio reception or provide inbound port forwarding through carrier NAT.

## Prepare RouterOS

Use a local management connection and save a backup off the router. The installer changes routes, firewall rules, container settings and a scheduler. Review existing policy routing and overlapping subnets first.

1. Check `/system/resource/print`, `/system/package/print`, `/system/device-mode/print` and `/disk/print`. The project preflight requires ARM64, more than 64 MiB free RAM and suitable ext4 storage. The lifecycle tests target RouterOS 7.25.3. Check VETH `container-mac-address` support on older versions.
2. Install the matching RouterOS `container` package and follow [MikroTik's device-mode procedure](https://manual.mikrotik.com/docs/containers/) if disabled. Arrange physical access before changing device mode.
3. Reuse mounted storage. **Keep existing USB data.** Create only missing directories under `usb1/telekom-xlat` using the [directory layout](../deploy/mikrotik/README.md#2-directory-structure-on-router-usb-usb1). Check disk selection if multiple disks are present.
4. Reserve `172.31.64.0/24`, `192.0.0.1–3` and `fd9b:64:1::/48` for the CLAT example. Check the script's WAN selection (`lte1` or `ether1`), LAN bridge and firewall order. The scripts reserve `[tayga-unified:…]` comments and the `tayga-*-envs` lists.

## Install one profile

**Offline upload is the most predictable option.** [Verify](install.md#verify-the-download) `tayga-arm64.tar` and `tayga-routeros-scripts.zip` from the same release. Extract the ZIP on your workstation. In WinBox Files upload the TAR intact to `images/` and all `routeros-*.rsc` files directly to `scripts/`. Alternatively build with `./scripts/build-arm64.sh` and use `dist/tayga-arm64.tar` plus `deploy/mikrotik/routeros-*.rsc` from that checkout. The v0.9.17 release bundle includes the updated policy and cleanup scripts.

For registry installation, upload the scripts and set these globals before importing the installer. Use the NAT64 image for the other profile. A missing local TAR can trigger a registry pull automatically, so check the filename and version even when using local files. Keep `AllowRemoteScriptFetch` off.

```routeros
:global UseRegistry true
:global RegistryUrl "https://ghcr.io"
:global RemoteImage "ghcr.io/antongrizli/tayga-clat:v0.9.17"
```

**Mobile CLAT.** Run the audit first. Resolve failures before the second import. If discovery needs an explicit resolver, set `:global UplinkDns64 "RESOLVER_IP"` with the operator's actual IP first. This can change shared container DNS.

```routeros
:global AUDITMODE "clat"
/import file-name=usb1/telekom-xlat/scripts/routeros-preflight.rsc
```

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-install-clat.rsc
/import file-name=usb1/telekom-xlat/scripts/routeros-verify.rsc
```

**Separate LAN IPv6 decision.** DHCPv6 prefix delegation gives the LAN a routed prefix. CLAT can work without it. Only if clients also need IPv6 and there is no routed LAN prefix, review the optional `EnableLanNat66=true` setting before installation. It adds LAN masquerade and advertises a ULA (`LanBridge` defaults to `bridge`, `LanUlaPrefix` to `fd00:88::1/64`). Choose a unique non-overlapping prefix. This is separate from the translator's own masquerade. Leave site FastTrack rules unchanged during initial validation.

**Local NAT64 instead.** Use this on a router with working IPv4 and an IPv6-only LAN. Replace `vlan60` with an existing inside interface. Reserve `192.168.238.0/30`, `192.168.240.0/20`, `fc68::/126` and the translation prefix. If using the registry, change `RemoteImage` to `ghcr.io/antongrizli/tayga-nat64:v0.9.17`.

```routeros
:global AUDITMODE "nat64"
:global Ipv6OnlyLanInterfaces "vlan60"
:global AllowLocalNat64 "yes"
/import file-name=usb1/telekom-xlat/scripts/routeros-preflight.rsc
```

After a pass, import `routeros-install-nat64.rsc` from the same directory. Check the route for `64:ff9b::/96` via `fc68::2` and the pool return route. Give intended clients access to DNS64 at `fc68::2` over UDP and TCP 53 and include their prefix in `DNS64_ALLOW_CIDRS`. Test from that VLAN.

## Controller policy

The [controller](../deploy/mikrotik/routeros-controller.rsc) checks `tayga-policy-envs` first, then the profile lists. Keep slot names and health counters under script control.

| Key | Effect |
|---|---|
| `POLICY` | `auto` manages routes and service state. `manual` skips automatic switching. |
| `PreferDirectIpv4` | Leave `yes` for native IPv4 preference. |
| `LAN_REQUIRES_IPV4` | `yes` requests CLAT fallback if the direct path fails. |
| `AllowLocalNat64` | `yes` allows local NAT64 for IPv6-only networks when IPv4 works. |
| `Ipv6OnlyLanInterfaces` | Comma-separated existing interface names for local NAT64. |

## Verify and recover

```routeros
/container/print detail
/system/script/environment/print where name="TaygaState"
/log/print where message~"tayga-controller"
/ip/route/print detail where dst-address=0.0.0.0/0
```

With `POLICY=auto` and `PreferDirectIpv4=yes`, `DIRECT` and a stopped CLAT container can be healthy. In `CLAT_ACTIVE` expect the main IPv4 default via `172.31.64.2`. Test `/ping 1.1.1.1 src-address=172.31.64.1 count=3` while CLAT is running, then repeat the LAN HTTP test and [check counters](monitoring.md). `NAT64_ACTIVE` serves the specified IPv6-only interfaces. For `CONFIG_ERROR` check interface names and policy. For `DEGRADED` check the WAN, discovery and the probe routes before changing defaults.

Use `/import file-name=usb1/telekom-xlat/scripts/routeros-disable.rsc` to withdraw service and `routeros-enable.rsc` to resume. For a new TAR use `routeros-upgrade.rsc`, verify traffic again and use `routeros-rollback.rsc` if needed. Review [removal scope and FastTrack diagnostics](../deploy/mikrotik/README.md) before `routeros-remove.rsc`. Keep a separate copy of state and verify native routes after removal.
