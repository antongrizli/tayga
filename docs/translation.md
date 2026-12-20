# How TAYGA maps addresses

[User guide](README.md) · [Configuration](configuration.md)

## Stateless versus Stateful NAT64

Most people are familiar with stateful NAT, which allows N:1 address mapping
by tracking TCP and UDP sessions and rewriting port numbers on each packet.
Most commonly this is used to translate sessions from multiple "internal"
hosts (which are numbered with private IPv4 addresses) onto a single global
IPv4 address on the NAT device's "external" interface.

Stateless NAT does no such session tracking or port number rewriting.  It
simply performs a 1:1 substitution of IP addresses using a mapping table
provided by the network administrator.  For example, an organization whose
global address allocation was `198.51.100.0/24` but whose hosts were using
addresses in `192.0.2.0/24` could use a stateless NAT to rewrite `192.0.2.1`
into `198.51.100.1`, `192.0.2.35` into `198.51.100.35`, etc, in the outbound
direction, and the reverse in the inbound direction.  This is commonly done
when an organization moves to a new ISP and receives a new IPv4 address
delegation of the same size as their old delegation but does not want to
renumber their network.

TAYGA and other stateless NAT64 translators operate in this fashion.  When
translating packets between IPv4 and IPv6, the source and destination
addresses in the packet headers are substituted using a 1:1 mapping.  This
means that, in order to exchange packets across the NAT64, each IPv4 host must
be represented by a unique IPv6 address, and each IPv6 host must be
represented by a unique IPv4 address.  How this mapping is performed is
discussed in the next sections.

In situations where stateful NAT64 is required, TAYGA can be used in
combination with a stateful IPv4 NAT such as the iptables MASQUERADE target.
This allows the administrator a great deal more flexibility than if stateful
NAT were implemented directly in TAYGA.

## Mapping IPv4 into IPv6

TAYGA maps IPv4 addresses into the IPv6 network according to RFC 6052.  This
states that a 32-bit IPv4 address is embedded according to the length of a designated IPv6
prefix, which we call the NAT64 prefix. The resulting IPv6 address can be
used to contact the IPv4 host through the NAT64.

The NAT64 prefix should be assigned out of a site's global IPv6 address
allocation.  For example, if a site is allocated `2001:db8:1::/48`, the prefix
`2001:db8:1:ffff::/96` could be set aside for NAT64.  (There are several options
for the length of the NAT64 prefix, but a /96 is recommended.)  The IPv4 host
`198.51.100.10` could then be accessed through the NAT64 using the address
`2001:db8:1:ffff::c633:640a`.  Conveniently, it is possible to use the syntax
`2001:db8:1:ffff::198.51.100.10` instead.

RFC 6052 also specifies a Well-Known Prefix `64:ff9b::/96` which can be used for
NAT64 service rather than allocating a prefix from the site's IPv6 address
block.  However, this comes with several restrictions, primarily that hosts
with private IPv4 addresses (10.x.x.x, 192.168.x.x, etc) cannot be accessed
through the NAT64.  See RFC 6052 for more information.

If NAT64 service is needed for only a few hosts instead of the entire IPv4
address space, TAYGA can be configured without a NAT64 prefix, and address
maps can be assigned on a host-by-host basis.

## Mapping IPv6 into IPv4

Being a stateless NAT, TAYGA requires that a unique IPv4 address is assigned
to every IPv6 host that needs NAT64 service.  This assignment can be done
statically by the network administrator, or dynamically by TAYGA from a pool
of IPv4 addresses designated for this purpose.

Static address mapping is desirable for servers or other hosts requiring a
well-known address.  Statically mapped addresses may be entered into DNS, for
example.

Dynamic address mapping allows TAYGA to assign IPv4 addresses to IPv6 hosts as
they are needed. The default minimum lease is two hours and four minutes
after the last matching packet. Dormant assignments may survive up to two
weeks if the pool has capacity. Configure a writable data directory to
retain leases across restarts. Session continuity also depends on the
upstream NAT and routing state.

Use `log dyn` to record assignments in the service log.
