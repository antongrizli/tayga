# Release notes

## v0.9.17 · 20 December 2026

[Download v0.9.17](https://github.com/antongrizli/tayga/releases/tag/v0.9.17) · [Compare with v0.9.16](https://github.com/antongrizli/tayga/compare/v0.9.16...v0.9.17)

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

[Installation](install.md) · [RouterOS upgrade and recovery](mikrotik.md#verify-and-recover) · [Prometheus setup](monitoring.md#export-prometheus-metrics) · [Full changelog](../CHANGELOG.md)
