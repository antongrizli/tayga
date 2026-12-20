# Changelog

Changes for this fork are recorded here. Releases use semantic version tags.

## [Unreleased]

## [0.9.17] - 2026-12-20

[User guide](https://antongrizli.github.io/tayga/) · [Upgrade guide](https://antongrizli.github.io/tayga/release-notes/) · [Compare with v0.9.16](https://github.com/antongrizli/tayga/compare/v0.9.16...v0.9.17)

### What changed

- **MikroTik.** The unified scripts preserve existing FastTrack policy, check for existing WAN masquerade and remove more TAYGA-owned state. Removal stops if an unrelated static interface-list entry still refers to a managed interface. The verification script reports FastTrack activity on translated connections.
- **Monitoring.** Export Prometheus counters alongside JSON with `--metrics-file` or `TAYGA_METRICS_FILE`. The daemon writes an atomic snapshot every five seconds without opening a listening port.
- **Reloads and leases.** SIGHUP validates reloadable settings and maps before applying them. A rejected update leaves the previous mappings active. Dynamic lease persistence and recovery have been corrected.
- **Translation.** Static IPv6 mappings support longest-prefix matching and hairpin translation. The new `icmp-v4-pool` setting selects IPv4 sources for ICMP errors when the original IPv6 source has no mapping.
- **Reliability.** Fixes cover DNS64 response truncation, chroot startup and conflicting telemetry paths. The optional Linux tc-bpf prototype remains experimental.

### Before upgrading from v0.9.16

1. **Check CLAT discovery.** Public NAT64 fallback now requires explicit consent. Prefer your operator's PREF64 or DNS64 resolver. The container option `ALLOW_PUBLIC_NAT64_FALLBACK=true` permits third-party discovery. The separate `FALLBACK_TO_WELL_KNOWN_PREFIX` option only tries the standard prefix.
2. **Check private destinations.** The NAT64 container now defaults to `TAYGA_WKPF_STRICT=true`. Use a network-specific prefix for private IPv4 targets and update DNS64 to match.
3. **Validate configuration.** Replace `tun-steering groups` with `kernel` or review the experimental `flows` mode. Remove overlaps between `map-file` entries and `dynamic-pool`. Run `tayga --check-config -c FILE` with the new binary.
4. **Back up and verify.** Preserve configuration and lease data. On RouterOS, keep the previous working slot and use the image and scripts from the same release. After upgrading, verify the winning route, a real client connection and fresh counters.

### Added

- `tc-bpf` subnet EAM & live kernel verification: added RFC 7757 subnet EAM suffix synthesis (`tayga_bpf_eam_4to6()` / `tayga_bpf_eam_6to4()`), `src_prefix_len` map value field with `(32 - l4) <= (128 - l6)` validation, `LIBBPF_PIN_BY_NAME` (`__uint(pinning, 1)`) map auto-pinning in `tayga_tc_fastpath.c`, and live `cls_bpf` + `veth` + Scapy E2E test (`contrib/tc-bpf/test_kernel_e2e.sh` / `make -C contrib/tc-bpf test-kernel` in CI `linux-kernel`).
- Unit tests in `unit_conffile` (auto `ipv6-addr` synthesis alongside shorter EAM prefixes) and `unit_addrmap` (`load_dynamic()` malformed/conflict/duplicate/future-timestamp handling and `dynamic_get_stats()`).
- `tc-bpf` helper (`tayga-tc-ctl`): added `map-file` directive parsing and Linux `bpffs` syscall synchronization (`--sync-maps <tayga.conf> <pin_dir>` and `--read-stats <pin_dir> [--json]`) without `libbpf`.
- CI checks in `review-gates.yml` for `make -C contrib/tc-bpf clean test` and `make microbench` GitHub Step Summary reporting.
- `icmp-v4-pool PREFIX/LEN` (RFC 6791): deterministic pool-based IPv4 source address selection for ICMPv4 errors originated from untranslatable IPv6 sources, falling back to `ipv4-addr`.
- Full `SIGHUP` configuration hot-reload (`config_reload()`): parses and validates the updated configuration in isolation and atomically applies reloadable settings and mappings without recreating the TUN interface, retaining active state on validation errors or immutable mode changes.
- RFC 7757 §4.2 hairpinning (`map_ip6_to_ip4_hairpin()` / `hairpin_6to4to6()`) and overlapping static IPv6 EAM prefixes resolved by longest-prefix match.
- Experimental `tc-bpf` stateless fast-path specification ([docs/performance/tc-bpf-fastpath.md](https://github.com/antongrizli/tayga/blob/v0.9.17/docs/performance/tc-bpf-fastpath.md)) and standalone prototype + control helper (`contrib/tc-bpf/`).
- Unit test suite `unit_nat64` for scalar packet/ICMP/offload translation paths, plus expanded coverage for `dns64_serve`, `ra_supervisor`, `tun_probe`, `conffile` (`config_reload`), and `tun_steering`.
- `--metrics-file FILE` (`TAYGA_METRICS_FILE`): optional Prometheus text-format counters for the node_exporter textfile collector, rewritten atomically with every status JSON write (every 5 s, on SIGUSR2 and at shutdown); no listening socket.
- `make analyze` (clang static analyzer via `scan-build`) with a CI gate.
- `make coverage`: unit-test line and branch coverage report (`gcovr`) failing below `COVERAGE_MIN=71` / `COVERAGE_BRANCH_MIN=57`.
- `make microbench`: translator microbenchmark.
- Nightly fuzzing workflow with a persistent corpus.

### Changed

- Hot-path address validation/mapping optimizations in `src/addrmap.c`: compact bitmask/shift checks in `validate_ip4_addr()`, deduplicated `is_wkpf_private_violation()` guard checking `gcfg.wkpf_strict` first, and gating RFC 6052 canonicalization in `map_ip6_to_ip4()` on `gcfg.cache_size`.
- Activated and expanded Scapy integration tests for RFC 7757 EAM unequal suffixes, overlapping IPv6 EAM LPM ranges, RFC 4884 ICMPv4 extensions, and `map-file` / `dynamic-pool` overlap rejection (`0` expected failures across all 6 suites).
- Retired `tun-steering groups` in favor of `kernel` (default) and `flows`.
- Decomposed daemon startup and lifecycle state in `src/tayga.c` (`struct tayga_runtime` and single-purpose initialization/loop helpers).
- `src/helpers/pref64-discover.c` is split into `pref64-discover.c`, `pref64_ra.c`, `dns64_serve.c`, `ra_supervisor.c` and `tun_probe.c`; builds that compiled the single file directly must now use `make pref64-discover` or compile all five.

### Fixed

- `addrmap_reload()` now rejects `map-file` entries overlapping `dynamic-pool`.

- RFC 6052 §2.2 compliance: `extract_from_prefix()` now ignores unused suffix and u-octet bits for non-`/96` prefixes instead of rejecting valid packets.
- RFC 6890 compliance: `192.88.99.0/24` (RFC 7526 deprecated 6to4 Relay Anycast) is treated as non-global under `wkpf-strict`.
- RFC 6147 §5.1 DNS64 truncation handling: `build_dns64_reply()` sets `TC=1` when answers overflow the buffer and `dns_advance()` relays upstream `TC=1` responses directly.
- Normalized `--metrics-file` and `--status-file` destination comparison (preventing symlink/duplicate-slash collisions) and scoped telemetry `.tmp` cleanup to each target basename.
- `docs/rfc.md` now describes the implemented RFC 7757 unequal-suffix handling, overlapping EAM prefixes, hairpinning, RFC 6052 suffixes, and RFC 6791 `icmp-v4-pool`.

## [0.9.16] - 2026-11-10

### Added

- RA prefix supervision for managed CLAT profiles: lifetime renewal, withdrawal/expiry shutdown, foreground translator restart on prefix change, and forwarding of service signals. Managed NAT66 prefix changes stop the translator while the network controller rebuilds owned rules; failed replacement attempts restore the saved network profile and exit without starting a stale translator.
- Deterministic ICMP token accounting regressions and Linux/FreeBSD RA-supervisor lifecycle scenarios; extended DNS64 regressions cover all RFC 6052 prefix lengths and large/non-first EDNS OPT records.

- RFC 8781 PREF64 discovery from Router Advertisements now also works on FreeBSD (`pref64-discover -i <if>`); the installer picks the IPv6 default-route interface via `route(8)`.
- `flow-label zero|compute` (RFC 6437): optional keyed-hash IPv6 Flow Label for IPv4-to-IPv6 translation, including the GSO paths; default stays `zero` per RFC 7915.
- Flat per-prefix-length index for immutable configurations with at least 9 static maps; `find_map4`/`find_map6` become O(lengths x log N) instead of a linear list scan (about 30x faster at 3000 entries).
- Status JSON counters `icmp_sent_packets` (ICMP originated by the daemon) and `self_packets` (packets answered locally). For scalar one-input/one-output traffic these counters support `rx == (tx - icmp_sent) + dropped + self`; covered by `test/system/test_stats_balance.py`.

- `worker-affinity` also accepts a CPU list (`worker-affinity 4-6,8`: worker i on the i-th listed CPU); CPUs outside the allowed set are skipped with a warning.
- `pref64-discover --supervise-ra` options `--runtime-dir DIR` (publishes `active-prefix`), `--initial-prefix` and `--initial-lifetime`; `tayga-ctl status` and the NAT64 readiness probe report the prefix the translator really runs.
- Status JSON `gso.dropped_segments`: segments of a software-GSO aggregate that were not delivered (exact after a mid-stream write failure).
- `scripts/ci/openwrt_feed.py` fetches OpenWrt feed packages through the usign-signed `Packages` index; CI no longer pins per-package hashes that break when a feed is rebuilt.

### Changed

- The RA supervisor keeps the active PREF64 while any router still advertises it instead of restarting the translator on every advertisement with another prefix, solicits three times at start-up and keeps running (soliciting with back-off) after the prefix is withdrawn or expires instead of exiting and consuming the service restart budget.
- `hash-bits` defaults to a size derived from `cache-size` (128 to 16384 buckets) unless set explicitly.
- `uptime_sec` in the status JSON uses the monotonic clock; JSON strings keep valid UTF-8 and escape invalid bytes.
- `pref64-discover --serve-dns64` handles queries concurrently (a slow upstream name no longer delays other names; table of 64 in-flight queries, then SERVFAIL) and sets the synthesized AAAA TTL from the A record, bounded by an SOA MINIMUM in the response (RFC 6147 5.1.7) instead of a fixed 60 s.
- New `worker-affinity on|off` directive (Linux, default off): pins worker thread i to the i-th allowed CPU. Verified on a live daemon (4 workers on CPUs 0-3). A/B on an 8-vCPU Lima guest (flows, 3 workers, clients pinned per CPU, 10 pairs) was slower with it on in every pair (about -28% download, -30% upload, 2-3x retransmits/GB), so it stays off by default; enable only after measuring your own topology.
- eBPF `tun-steering=flows` now hashes the ports of DCCP (33), SCTP (132) and UDP-Lite (136) in addition to TCP/UDP, so those flows spread across queues instead of sticking to one address-pair bucket.

### Fixed

- Hardware-GSO IPv4 validation did not require the transport header to lie inside the packet: an IPv4 header whose IHL consumed the whole buffer made `gso_translate_tcp_4to6` read one byte past it (found by the `fuzz_gso` CI smoke run; regression input kept in `test/fuzz/regress/fuzz_gso/`).
- An unusable `NOTIFY_SOCKET` inherited from the environment is a warning, not a start failure.
- ICMP error rate limiter no longer spins on its flag or reads the clock inside the critical section; a worker that loses the race refuses the error.
- With `flow-label compute` the quoted datagram inside a translated ICMP error keeps a zero Flow Label.
- Leftover temporary files of a killed process (`dynamic.map.XXXXXX`, `.tayga-status.<pid>.<n>`, `<profile>.conf.ra.XXXXXX`) are removed at start-up; status files of other live daemons are left alone.
- `clat-info.json` (`pref64_source`) is read through a directory descriptor opened before `chroot()`; its parser accepts any JSON whitespace.
- Render telemetry JSON in memory and write it outside the shared collection lock; retain per-destination publication order so a slow old export cannot replace a newer snapshot. Metadata cache reads use monotonic refresh scheduling and reject non-regular input files.
- Make the package-upgrade operation-lock fixture portable to FreeBSD and retain coverage for refusing to delete a foreign stale lock. Find Bash through PATH in benchmark regressions and build the UDP drain guard test helpers in an isolated temporary directory instead of silently skipping a stale binary path.

- FreeBSD managed profile now restarts a crashed translator (`daemon -r`, 3 s delay, at most 5 starts per 120 s) and rebuilds the tun(4) addresses, routes and PF anchor before every start, because FreeBSD drops them when the translator dies; `service tayga-managed status` now reports the supervisor correctly.
- OpenRC managed profile now restarts a crashed translator through `supervise-daemon` (2 s delay, at most 5 restarts per 120 s, like the systemd unit) and clears stale network state before a manual restart.
- Prepare systemd readiness sockets before chroot and send READY independently of the logging destination.
- Honor the configured initial ICMP burst and preserve fractional token refill; retain separate PMTU budgets.
- Require operating-system entropy for DNS discovery TXIDs and preserve larger EDNS OPT records in synthesized A queries.
- Support non-/96 DNS64 prefixes in managed readiness and translated HTTP verification.
- Count originated ICMP only after successful TX/completion and avoid duplicate synchronous software-GSO drop accounting.
- Save dynamic mappings with unique owner-only temporary files and report directory synchronization failures.
- Retain a controller-owned configuration for network undo, including FreeBSD TUN removal after an RA supervisor snapshot has been deleted.

- Packets rejected with an ICMP error (Time Exceeded, Packet Too Big, unknown protocol to self) and unknown ICMP types addressed to the daemon are now counted as drops, consistently with the other reject paths.

## [0.9.15] - 2026-11-02

### Changed

- FreeBSD CLAT Proxy NDP now uses a proxy neighbor for the translated address and an owned uplink alias for the daemon identity, avoiding conflicting TUN assignments.

- FreeBSD PF activation now requires administrator-provisioned root NAT/filter calls for `tayga_sfx/*`. The controller only loads its child anchor; root ruleset reconstruction and reload were removed after a real VM gate demonstrated global limit resets. Missing root calls fail activation with network rollback.

### Fixed

- Initialize the BSD TUN address-family header on normal IPv6-to-IPv4 data output; previously TCP/UDP replies could be discarded by the kernel.
- Detect byte order through compiler-defined macros on FreeBSD as well as Linux, restoring valid ICMP echo checksum translation.

### Added

- Document the production Minisign public key and release verification procedure; provide an isolated manual signing-credential check without release publication.
- A shared release platform contract drives seven Linux binary/SFX/native-package targets, FreeBSD installers, required OpenWrt IPK/APK3 subpackages and RouterOS assets; assembly rejects incomplete or unexpected bundles.
- Read-only signed bundle preflight and candidate-only CI with temporary signing keys, immutable source SHA selection and independent publication guards.
- Native archive metadata validation and real nFPM format/architecture gates; pinned SDK export checks OpenWrt package identity before publishing CI candidates.

- Isolated two-VM OpenWrt DHCPv6 gate with odhcpd IA_NA/IA_PD leases, renew stability and live prefix renumbering through odhcp6c; enabled for IPK/APK CI.

- Optional independent OpenWrt package upgrade/recovery coordinator with a persistent archive/state journal, startup fencing, manager/readiness rollback and boot recovery tests.

- Booted OpenWrt 25.12.6 APK lifecycle/networking gate with release-specific input pins, live package hooks and mixed-format rejection; shared IPK regression coverage.

- Pinned OpenWrt 25.12.6 SDK/APK package gate, APK versioned runtime dependencies and matching rootfs lifecycle tests; retained 24.10.8 IPK compatibility.

- Optional OpenWrt NAT64/SIIT netifd/fw4 package with owned TUN/routes, bounded firewall checks, stale-teardown protection and cleanup on stop/removal.

- Optional netifd uplink tracking and filtered OpenWrt iface hotplug handling, with WAN suspension/resume, stable address/prefix/route fingerprints and manual-stop protection.

- Booted OpenWrt QEMU procd/overlay lifecycle gate with real reboot, prepared-journal power-cut recovery, process ownership checks and saved reports/logs.

- Optional OpenWrt procd/UCI service for preconfigured external networking, persistent configuration publication/recovery, and an unprivileged `--check-config` daemon mode.

- Target/ABI-checked OpenWrt SDK binary-only package recipe and source snapshot manifest; separate apk/opkg dependency planning and opkg file ownership protection.

- Native unsigned APK/DEB/RPM package builder with standard `/usr` paths, package ownership isolation, config/data retention tests and an APK dependency pin for managed profiles.

- Self-extracting release installers with verified payloads, per-platform binaries, a universal bundle and native FreeBSD artifact gates.
- Linux CLAT/NAT64/SIIT profile wizard, systemd/OpenRC activation, readiness checks, owned iptables/nftables rules and transactional reconfiguration/uninstall.
- Disposable-container CLAT-to-NAT64 HTTP/ICMP and cleanup gates, plus portable installer ownership/rollback regressions.

- Debian AppArmor-compatible owned Unbound configuration, verified with live DNSSEC and systemd-resolved.

- Optional profile-owned Unbound DNS64 and CLAT public DNS through systemd-resolved, with scoped cleanup.

- Early systemd/OpenRC recovery of interrupted activations after reboot, without replaying old kernel journals; native VM reboot/power-cut tests.

- Independent activation watchdog with SIGKILL recovery, atomic commit, owned-session cancellation, persistent snapshots and manual `tayga-ctl recover`.

### Fixed

- Ignore stale dynamic mapping state when no dynamic pool is configured.
- MikroTik RouterOS deployment: add `bridge-clat` and `bridge-nat64` to interface list `LAN` so default firewall allows forwarded container traffic.
- MikroTik RouterOS deployment: register static IPv6 neighbor for container VETH interface, resolving RouterOS 7 neighbor discovery drops on secondary bridges.
- MikroTik RouterOS deployment: remove duplicate blocking container image archive check in `routeros-install-nat64.rsc` to allow registry pulls (`useRegistry=true`).
- MikroTik RouterOS removal: clean up project-owned static IPv6 neighbors and interface list memberships in `routeros-remove.rsc`.
- Observability: add portable POSIX shell/sed fallback for `TAYGA_PID` detection in `tayga-status` when `python3` is not present in minimal container environments.

## [0.9.14] - 2026-10-19

### Fixed

- Reject a missing configuration path before calling libc, avoiding a static musl amd64 crash.

- Resolve release tags to one verified source commit and reject unprepared or mismatched version metadata.
- Require compiler, platform, sanitizer and kernel gates before publishing saved, smoke-tested release artifacts.
- Parse supported release tag prefixes consistently and keep prereleases from updating `latest`.

- Keep eBPF flow buckets on their first worker across packet sizes and reloads.
- Reserve IPv4 IDs for empty software GSO output and offload split-tail TCP checksums.
- Clear segmentation metadata on single TCP packets, preventing kernel forwarding drops with TCP options.
- Validate direct software GSO inputs and avoid expected startup errors for disposable TUNs.

- Complete circular dynamic-pool allocation before reclaiming dormant leases.
- Restore the default build, header dependencies, build-flag tracking and static linkage transitions.
- Repair paths after the source, benchmark and test directory migration.
- Make man-page drift checks fail on generator errors and preserve build metadata.

### Added

- Direct groups/flows BPF, lifecycle and TCP checksum-completion wire regressions.
- Alternating TCP recovery trials with deterministic data ports and fail-closed acceptance reports.

- RFC 7757 explicit mappings with arbitrary IPv6 prefix lengths that can hold the IPv4 suffix.
- Isolated unit outputs, a shared test library, benchmark and fault-shim build targets.
- An installable `taygabench` package, CLI and standalone benchmark assembly.
- Contributor, security, architecture, testing and release documentation.

## [0.9.13]

The historical release predates this changelog. See the repository's tagged release
for its original notes; this entry makes no additional validation claims.
