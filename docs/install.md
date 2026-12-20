# Install TAYGA

[User guide](README.md) · [MikroTik](mikrotik.md) · [Configuration](configuration.md) · [Monitoring](monitoring.md)

## Choose a target

Run `uname -sm` on the target, not on the download workstation. Check the userland ABI as well, especially on 32-bit ARM systems with a 64-bit kernel. These are the files published for [v0.9.17](https://github.com/antongrizli/tayga/releases/tag/v0.9.17). Availability does not imply a hardware test on every model.

| Device or OS | Release architecture suffixes | Installation choices |
|---|---|---|
| Linux PC, server, SBC or VM | `amd64` (x86_64), `arm64` (aarch64), `armv7` (32-bit hard float), `armv6`, `ppc64le`, `riscv64`, `s390x` | [Shell installer](#managed-installer), [DEB, RPM, Alpine APK](#native-linux-packages), [standalone](#standalone-or-source) |
| FreeBSD 15 | `amd64`, `arm64` | [Shell installer with rc.d and PF](#managed-installer), [standalone](#standalone-or-source) |
| Linux container host | `amd64`, `arm64`, `armv7` | [GHCR, image TAR or local build](container/README.md) |
| MikroTik RouterOS 7 | ARM64 for the unified installer | [Local TAR or registry and RouterOS scripts](mikrotik.md) |
| OpenWrt 24.10.8 or 25.12.6 | `armsr/armv8`, `aarch64_generic` | [OpenWrt IPK or APK](#openwrt) |

On a Raspberry Pi, choose the installed Linux ABI. For a NAS check TUN and network administration permissions. For RouterOS ARM32, x86/CHR or a router without container support, the ARM64 preflight will fail even if another image exists. Use a separate supported Linux gateway and route the relevant traffic to it. Windows and macOS have no native release here. A Linux VM needs its own working forwarding and return routes.

## Verify the download

Download the chosen assets, `SHA256SUMS` and `SHA256SUMS.minisig` from **one tag**. Obtain the [release key](release-signing.pub) from a trusted checkout and [verify its fingerprint](dev/release-signing.md). For example, on Linux with Minisign and GNU coreutils, in the download directory:

```sh
asset=tayga-installer-linux-arm64.sh
minisign -Vm SHA256SUMS -p /trusted/path/release-signing.pub &&
  awk -v file="$asset" '$2 == file { print }' SHA256SUMS | sha256sum -c -
```

Require a valid signature and `OK` for each selected file before execution or upload. On macOS use `shasum -a 256 -c -`. Registry digests in `published-images.json` are published **after** signing. Its separate checksum is outside the [signed inventory](dev/release-signing.md). Use a signed TAR when you need Minisign verification, or independently confirm the registry digest before pinning it.

## Managed installer

Use `tayga-installer-OS-ARCH.sh`, `tayga-installer-linux-universal.sh` for Linux or `tayga-installer-universal.sh` for all nine OS/CPU combinations. The examples below use Linux ARM64. Change the filename for your system.

```sh
installer=tayga-installer-linux-arm64.sh
sh "$installer" --help
sh "$installer" --mode=nat64 --check-deps
sh "$installer" --mode=nat64 --configure-only=nat64.conf
cat nat64.conf
```

Previewing generates a file without activating it. Choose [profile settings](configuration.md#managed-profile-options) before installation. Use a local console or separate management path. Activation changes routes, forwarding and firewall state.

- **Linux** uses systemd or OpenRC. Install TUN, iproute2, sysctl, curl, setsid, flock, timeout and a supported firewall backend. `--mode=nat64 --install-deps` explicitly requests package installation. Managed CLAT expects an existing IPv4 gateway for protected access routes. If none exists, plan manual routing or use the RouterOS profile.
- **FreeBSD** uses `tun64` and rc.d. Install both [root PF anchor calls](dev/freebsd-pf.md) before activation. Leave Linux multiqueue and offload options out.
- **One managed profile per host.** Use the wizard below or replace it with an unattended command after reviewing the parameters. The wizard generates its own configuration.

```sh
sudo sh "$installer" --wizard
sudo tayga-ctl status
sudo tayga-ctl test
```

For unattended NAT64, `sudo sh "$installer" --mode=nat64 --yes` applies defaults. Supply the same overrides used for preview. The standard HTTP probe requires access to 1.1.1.1 and managed NAT64 readiness expects a canonical /96 ending in `::`. SIIT requires an additional test with an actual peer.

Use `sudo tayga-ctl reconfigure` for changes, `sudo tayga-ctl recover` after an interrupted activation and `sudo tayga-ctl uninstall` to remove the managed profile. Back up persistent data first. Use `--extract-only DIR` for an empty staging directory or `--mode=binary-only` for installation under `/usr/local` without activation. For unsupported targets inspect `--help` for explicit build and checksum-pinned download fallback requirements.

## Native Linux packages

Choose **one** compatible archive. Examples assume the verified ARM64 package in the current directory. For Alpine, the local unsigned package exception below relies on prior Minisign and checksum verification. Prefer a trusted package repository where available.

```sh
# Debian or Ubuntu
sudo apt install ./tayga-managed-0.9.17-1-arm64.deb
# Fedora or compatible RPM system
sudo dnf install ./tayga-managed-0.9.17-1-arm64.rpm
# Alpine only
sudo apk add --allow-untrusted ./tayga-managed-0.9.17-1-arm64.apk
```

Installation provides tools without activating a profile. Generate, inspect, validate and then apply:

```sh
sh /usr/libexec/tayga/configure.sh --mode=nat64 --output="$PWD/candidate.conf"
cat candidate.conf
tayga --check-config -c "$PWD/candidate.conf"
```

After review run `sudo tayga-ctl apply "$PWD/candidate.conf"` and `sudo tayga-ctl test`. Use the [coordinated upgrade procedure](../README.md#architecture--platform-support-matrix) for active packages. Avoid mixing a second installer with package ownership.

## OpenWrt

Run `ubus call system board` and check the release, target and ABI. **Alpine APK and OpenWrt APK are different formats.** For other boards use a [matching SDK build](dev/release-platforms.md#standalone-real-openwrt-release-build) and test the resulting packages on that target.

Copy verified files to `/tmp`. Install only the matching line as root, with the matching firmware feeds available for dependencies. Use the APK trust exception only for independently verified local archives without a trusted package signature.

```sh
# 24.10.8, armsr/armv8
opkg install /tmp/openwrt-24.10.8-armsr-armv8-tayga-managed-openwrt_0.9.17-r7_aarch64_generic.ipk
# 25.12.6, armsr/armv8
apk add --allow-untrusted /tmp/openwrt-25.12.6-armsr-armv8-tayga-managed-openwrt-0.9.17-r7.apk
```

The base package installs tools. Repeat with matching `-procd` for service supervision, `-network` for managed networking or `-upgrade` for coordinated updates. Avoid conflicts with the distribution's TAYGA package. Do not use the general Linux service installer here.

With `-procd`, prepare your own TUN, forwarding, routes and firewall for external mode. Put a reviewed regular file directly under `/etc/tayga` with inline maps. After successful validation:

```sh
tayga --check-config -c /etc/tayga/managed.conf
uci set tayga_managed.main.config='/etc/tayga/managed.conf'
uci set tayga_managed.main.network_mode='external'
uci set tayga_managed.main.enabled='1'
uci commit tayga_managed
/etc/init.d/tayga-managed start
logread -e tayga
```

Enable on boot with `/etc/init.d/tayga-managed enable` after testing. Reload to publish a new snapshot. For managed mode with `-network`, set `network_mode='managed'` and choose distinct `uplink` and `inside` logical interfaces. Review the [OpenWrt examples and upgrade commands](../README.md#architecture--platform-support-matrix) first. Use `stop` and `disable` before retiring the service.

## Standalone or source

Download and verify `tayga-OS-ARCH` and optionally `pref64-discover-OS-ARCH`. For example, on Linux ARM64:

```sh
sudo install -m 0755 tayga-linux-arm64 /usr/local/sbin/tayga
sudo install -m 0755 pref64-discover-linux-arm64 /usr/local/sbin/pref64-discover
```

Alternatively install a C toolchain, platform headers and GNU Make. Use `gmake` on FreeBSD. For development features replace the tag with a reviewed revision.

```sh
git clone --branch v0.9.17 https://github.com/antongrizli/tayga.git
cd tayga
make tayga pref64-discover
./tayga --help
```

Run from the build directory with `./tayga` or install the binaries as above. The source tree also supports `sudo make install` for the daemon and manual pages. See the [install targets](../mk/install.mk) for optional systemd and OpenRC integration. Continue with the [manual setup](configuration.md#manual-linux-setup). You own startup, routing, firewall rules and upgrades on this path.
