# TAYGA Unified Container for MikroTik RouterOS (Chateau 5G ax)

Start with the [MikroTik decision guide](../../docs/mikrotik.md) to check whether translation is required. See the [complete container settings](../../docs/container/README.md) and [monitoring guide](../../docs/monitoring.md).

Supports two operational modes in a single container image:
- **`MODE=clat` (Default)**: 464XLAT Customer-Side Translator (RFC 6877) with native RFC 7050 PREF64 discovery. Primary mode for IPv6-only LTE/5G uplinks (e.g., Deutsche Telekom).
- **`MODE=nat64`**: Stateless translation combined with RouterOS NAT44 bundled with Unbound DNS64 (RFC 6147) and dynamic mapping pool.

---

## 1. Prerequisites

- **Router**: MikroTik Chateau 5G ax (or any ARM64 / aarch64 RouterOS 7.x device).
- The network lifecycle tests use RouterOS 7.25.3 with the matching container package. Check for `container-mac-address` support before installing on older releases.
- **Container Feature**: Installed `container` package and enabled `/system/device-mode container=yes`.
- **External Storage**: USB flash drive / SSD formatted as `ext4`, mounted as `usb1`.
- **WAN Connectivity**: Native IPv6 connectivity on WAN (e.g. `lte1`) with active default route (`::/0`).

---

## 2. Directory Structure on Router USB (`usb1`)

Reuse existing storage. Create only missing directories on the mounted drive.

```routeros
/file/add name="usb1/telekom-xlat" type=directory
/file/add name="usb1/telekom-xlat/images" type=directory
/file/add name="usb1/telekom-xlat/rootfs" type=directory
/file/add name="usb1/telekom-xlat/scripts" type=directory
/file/add name="usb1/telekom-xlat/state" type=directory
```

---

## 3. Build & Upload Container Image

### On your build workstation / laptop:

```bash
# Build ARM64 single-platform image and export archive:
./scripts/build-arm64.sh

# Upload TAR archive and scripts to MikroTik router (replace router IP):
scp dist/tayga-arm64.tar admin@192.168.88.1:usb1/telekom-xlat/images/
scp deploy/mikrotik/routeros-*.rsc admin@192.168.88.1:usb1/telekom-xlat/scripts/
```

Alternatively, you can pull the multi-arch image directly from GitHub Container Registry:
```text
ghcr.io/antongrizli/tayga:v0.9.17
```

---

## 4. Deployment Lifecycle Scripts

The unified scripts reserve the `[tayga-unified:...]` comment namespace,
the controller scheduler and the environment lists `tayga-clat-envs`,
`tayga-nat64-envs` and `tayga-policy-envs`. Keep unrelated settings out of
these lists. The standalone examples use a different deployment layout.

### Step 1: Preflight Audit
Run the read-only preflight check to verify CPU architecture (ARM64), free RAM, ext4 USB storage, free disk space (>100MB), `device-mode container=yes`, and active IPv6 upstream:

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-preflight.rsc
```

### Step 2: Install CLAT (Primary Profile)
Deploys the container in CLAT mode, configures bridge/VETH, sets up NAT44, IPv6 firewall forward transit, and mandatory LTE WAN IPv6 masquerade and installs the controller. It prefers working direct IPv4 and checks CLAT using an isolated probe table before enabling the CLAT default route.

```routeros
# For standard deployments with native DHCPv6-PD:
/import file-name=usb1/telekom-xlat/scripts/routeros-install-clat.rsc

# Optional: If your mobile provider does NOT support DHCPv6-PD (common on LTE/5G):
# :global EnableLanNat66 true
# /import file-name=usb1/telekom-xlat/scripts/routeros-install-clat.rsc
```

### Step 3: Verify Health & Diagnostics
Inspect container state, link status, probe route latency, active routes, and container logs:

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-verify.rsc
```

### Step 4: Dual-Slot (A/B) Upgrade with Auto-Rollback
Safely upgrades the container to a new TAR image version using dual-slot (`rootfs/clat-a` <-> `rootfs/clat-b`) rotation. If the probe test fails on the new version, RouterOS **automatically executes a self-healing rollback** to the preserved previous working slot and restores routing:

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-upgrade.rsc
```

### Step 5: Temporarily Disable Service
Withdraws traffic steering routes and stops the container while keeping all configurations intact:

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-disable.rsc
```

### Step 6: Emergency Rollback
Actively restores the container from the previous working rootfs slot, verifies connectivity, and re-enables routes:

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-rollback.rsc
```

### Step 7: Clean Removal
Remove the unified deployment, including tagged list memberships, static
neighbors, controller state and the reserved environment lists. Use the same
RouterOS account as for installation. Review the configuration first and keep
a backup. Removing the LAN fallback also removes its tagged address and NAT.

```routeros
/import file-name=usb1/telekom-xlat/scripts/routeros-remove.rsc
```

An untagged static interface-list reference to a managed bridge or VETH
stops removal before teardown. Review its owner before detaching it. Deleting
the interface first can leave an unresolved ID such as `*19`. An ID alone
cannot identify its previous owner. The remover does not sweep unrelated IDs,
format disks or delete the deployment directory.

---

## 5. Environment Variable Contract

| Variable | Default | Allowed Values | Description |
|---|---|---|---|
| `MODE` | `clat` | `clat`, `nat64`, `diagnose` | Operational mode dispatcher |
| `TAYGA_WORKERS` | `3` | `0` .. `63` | Worker thread count (alias: `CLAT_WORKERS`) |
| `TAYGA_OFFLOAD` | `auto` | `off`, `tcp`, `udp`, `auto` | TUN segmentation offload (alias: `CLAT_OFFLOAD`) |
| `TAYGA_OFFLINK_MTU` | `1280` | `1280` .. `1500` | Offlink IPv6 MTU (alias: `CLAT_OFFLINK_MTU`) |
| `PREF64` | `auto` | `auto` or `/32,/40,/48,/56,/64,/96` | NAT64 prefix (auto tries RA then DNS64) |
| `ROUTER4` | `172.31.64.1` | IPv4 address | RouterOS IPv4 gateway on transport bridge |
| `CLAT_V4_CLIENT` | `192.0.0.1` | IPv4 address | Virtual IPv4 mapped client |
| `CLAT_V4_TAYGA` | `192.0.0.2` | IPv4 address | Virtual IPv4 address for TAYGA daemon |
| `CLAT_V4_HOST` | `192.0.0.3` | IPv4 address | Container host IPv4 address |
| `CLAT_V6_CLIENT` | `fd9b:64:1:ff::10` | IPv6 address | Virtual IPv6 mapped client |
| `CLAT_V6_TAYGA` | `fd9b:64:1:ff::11` | IPv6 address | Virtual IPv6 address for TAYGA daemon |
| `CLAT_V6_HOST` | `fd9b:64:1:ff::12` | IPv6 address | Container host IPv6 address |

---

## 6. Troubleshooting & Inspection

### View container status:
```routeros
/container/print detail
```

### View container live logs:
```routeros
/log/print follow where topics~"container"
```

### Run in-container diagnostics:
```routeros
/container/shell [find where comment~"tayga-unified"]
# Inside container shell:
/usr/local/sbin/diagnose.sh
```

---

## 7. Cellular WAN without DHCPv6-PD (Fixing test-ipv6.run Timeouts on LAN)

### Problem Background
In mobile cellular networks (LTE / 5G), carriers frequently allocate only a single `/64` interface address to the cellular modem (`lte1`) via 3GPP SLAAC (RFC 6459) and do **not** support DHCPv6 Prefix Delegation (DHCPv6-PD) on standard consumer APNs.

When this occurs:
1. `/ipv6/dhcp-client` remains stuck in `status=searching...`.
2. Any LAN address pool configuration relying on PD fails (e.g. `;;; address pool error: pool not found (I - INVALID)`).
3. If LAN devices configure ULA addresses (or retain stale prefixes), modern operating systems (macOS, Windows, iOS, Android) use RFC 8305 "Happy Eyeballs" and attempt IPv6 connections first. Because LAN IPv6 packets are blackholed at the router, **web pages take 20–30 seconds to load** while waiting for IPv6 timeouts before falling back to IPv4.
4. Testing tools like `https://test-ipv6.run/` report:
   > *"Your IPv6 connection times out when trying to connect. This suggests IPv6 is enabled but broken..."*

### Automated Fix with Installer
Before running `routeros-install-clat.rsc`, enable the LAN NAT66 fallback:

```routeros
:global EnableLanNat66 true
:global LanBridge "bridge"       # Optional: defaults to "bridge"
:global LanUlaPrefix "fd00:88::1/64" # Optional: defaults to "fd00:88::1/64"
/import file-name=usb1/telekom-xlat/scripts/routeros-install-clat.rsc
```

The installer preserves an existing LAN address and reuses an enabled,
unrestricted IPv6 masquerade on the selected WAN. Otherwise it installs
scoped masquerade rules for CLAT and, when requested, LAN traffic. A
disabled or source-restricted rule cannot cover every client. Keep shared
WAN rules in place while the deployment depends on them. Test a new
connection from a LAN client after installation.

## 8. IPv6 FastTrack and NAT66

The installers place managed IPv6 accepts after existing policy checks
and before the first unconditional forward drop, if present. Review custom
jump, reject and interface-list policies separately. The scripts leave
the administrator's FastTrack rules alone. A global rule may bypass queues
or conflict with policy routing. Keep the probes in their own routing
tables and review the [RouterOS packet flow](https://manual.mikrotik.com/docs/firewall-and-quality-of-service/connection-tracking/)
before changing acceleration.

During a TCP or UDP transfer through the CLAT, run `routeros-verify.rsc`.
The FastTrack section counts current connections from the CLAT transport
prefix `fd9b:64:1::/48` with both source NAT and FastTrack flags. It counts
flows with accelerated packets in each direction separately. A rule hit,
a successful ping or an idle counter alone cannot establish throughput or
CPU savings. Compare RouterOS CPU usage and container CPU usage separately
under the same load. The router still needs TAYGA for address translation.

## 9. Disposable CHR regression test

Start an isolated, empty RouterOS CHR 7.25.3 with the matching container
package and container mode enabled. Copy the two unified installers,
`routeros-remove.rsc` and [the lifecycle test](../../test/system/routeros-lifecycle.rsc)
to the root of the lab instance. Use only a disposable VM. The test changes
its configuration and leaves test fixtures for inspection.

```routeros
/system/identity/set name=tayga-test-chr
/import file-name=routeros-lifecycle.rsc
```

Look for the final `PASS` line. The test executes the network stages of
both installers before image creation, then exercises removal twice.
It covers VETH peer addresses, existing FastTrack policy, conditional drops,
NAT66, unowned references and controller state. It does not start a
translator or measure performance. Discard the VM after the run.
