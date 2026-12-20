# TAYGA user guide

TAYGA translates IPv4 and IPv6 packets on Linux and FreeBSD. It runs in user space and exchanges packets with the kernel through a virtual network interface (TUN). On MikroTik, the Linux container provides that environment.

**Start with the direction of traffic.** A device that can resolve a name to an IPv4 address still needs a path to reach it.

| What needs to connect? | What you need | Start here |
|---|---|---|
| IPv4 devices or apps behind an IPv6-only LTE/5G uplink | CLAT on your gateway and a reachable upstream NAT64 translator | [MikroTik walkthrough](mikrotik.md) or [Linux CLAT](clat/README.md) |
| IPv6-only clients reaching IPv4 servers through your IPv4 uplink | Local NAT64, a return route for the IPv4 pool and usually DNS64 | [NAT64 examples](nat64/README.md) |
| Known IPv4 and IPv6 endpoints with fixed address mappings | Stateless IP/ICMP translation (SIIT) and routes in both directions | [SIIT examples](siit/README.md) |
| Clients with working native paths to both families | Keep native routing. Translation is optional for fallback or isolated networks | [How to check](mikrotik.md#check-the-uplink) |

## Set up and operate

1. [Choose a build and verify it](install.md). Find the CPU, OS, package manager and service model for your device.
2. [Configure the daemon](configuration.md) or [set container variables](container/README.md). Managed installers generate the daemon file for you.
3. [Verify traffic, collect metrics and troubleshoot](monitoring.md). Check a real connection from a client as well as local counters.

These examples target [v0.9.17](https://github.com/antongrizli/tayga/releases/tag/v0.9.17). Read the [release notes and upgrade checklist](release-notes.md) before upgrading from v0.9.16. Use scripts and images from the same revision. A source build can report the same version as a release. Check the commit or available flags when in doubt.

## Understand the design

TAYGA maps addresses one to one. A dynamic pool retains address assignments, while session tracking and port sharing belong to a separate NAT layer. DNS64 synthesizes IPv6 answers for IPv4 destinations. It cannot translate a packet sent by an IPv4-only application.

Read [address mapping](translation.md), [MAP-T limitations](mapt/README.md), [protocol references](rfc.md) and [throughput diagnostics](performance/throughput-diagnostics.md). For contributors, see [architecture](dev/architecture.md), [tests](dev/testing.md) and [release platforms](dev/release-platforms.md).
