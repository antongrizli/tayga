#!/bin/sh
set -eu

TAYGA_RUNTIME_DIR="${TAYGA_RUNTIME_DIR:-/run}"
export TAYGA_RUNTIME_DIR

# Helper to enable kernel forwarding safely
enable_forwarding() {
  key=$1
  if sysctl -w "$key=1" >/dev/null 2>&1; then
    return 0
  fi
  if [ "$(sysctl -n "$key" 2>/dev/null)" = "1" ]; then
    return 0
  fi
  echo "ERROR: Kernel forwarding for $key is disabled ($key=0) and cannot be enabled in this container namespace. Enable forwarding on the host or launch container with --sysctl $key=1." >&2
  exit 1
}

# Validate unsigned integer helper
validate_uint() {
  var_name=$1
  var_val=$2
  case "$var_val" in
    ''|*[!0-9]*)
      echo "ERROR: $var_name must be an unsigned integer, got '$var_val'" >&2
      exit 64
      ;;
  esac
}

TAYGA_PREF64="${TAYGA_PREF64:-64:ff9b::/96}"
TAYGA_POOL4="${TAYGA_POOL4:-192.168.240.0/20}"
TAYGA_ADDR4="${TAYGA_ADDR4:-192.168.240.1}"
TAYGA_ADDR6="${TAYGA_ADDR6:-fc68::2}"
TAYGA_WORKERS="${TAYGA_WORKERS:-3}"
TAYGA_OFFLOAD="${TAYGA_OFFLOAD:-auto}"
TAYGA_OFFLINK_MTU="${TAYGA_OFFLINK_MTU:-1280}"
TAYGA_WKPF_STRICT="${TAYGA_WKPF_STRICT:-true}"
DNS64_UPSTREAM="${DNS64_UPSTREAM:-1.1.1.1,8.8.8.8}"
DNS64_DNSSEC="${DNS64_DNSSEC:-validate}"
TRUST_ANCHOR_FILE="${DNS64_TRUST_ANCHOR_FILE:-/usr/share/dnssec-root/trusted-key.key}"
DATA_DIR="${TAYGA_DATA_DIR:-/var/lib/tayga}"

validate_uint "TAYGA_WORKERS" "$TAYGA_WORKERS"
validate_uint "TAYGA_OFFLINK_MTU" "$TAYGA_OFFLINK_MTU"

validate_token() {
  var_name=$1
  var_val=$2
  case "$var_val" in
    ''|*[!0-9a-fA-F:./]*)
      echo "ERROR: $var_name contains invalid characters: '$var_val'" >&2
      exit 64
      ;;
  esac
}
validate_token "TAYGA_PREF64" "$TAYGA_PREF64"
case "$TAYGA_PREF64" in */32|*/40|*/48|*/56|*/64|*/96) ;; *)
  echo "ERROR: TAYGA_PREF64 must use prefix length 32, 40, 48, 56, 64, or 96 (got '$TAYGA_PREF64')" >&2
  exit 64 ;; esac
case "$TAYGA_POOL4" in ''|*[!0-9./]*|*//*)
  echo "ERROR: Invalid TAYGA_POOL4 '$TAYGA_POOL4'" >&2; exit 64 ;; esac
case "$TAYGA_POOL4" in */*) ;; *)
  echo "ERROR: TAYGA_POOL4 must include a prefix length (got '$TAYGA_POOL4')" >&2; exit 64 ;; esac
case "$TAYGA_ADDR4" in ''|*[!0-9.]*)
  echo "ERROR: Invalid TAYGA_ADDR4 '$TAYGA_ADDR4'" >&2; exit 64 ;; esac
case "$TAYGA_ADDR6" in ''|*[!0-9a-fA-F:]*)
  echo "ERROR: Invalid TAYGA_ADDR6 '$TAYGA_ADDR6'" >&2; exit 64 ;; esac
case "$TAYGA_ADDR6" in *:*) ;; *)
  echo "ERROR: Invalid TAYGA_ADDR6 '$TAYGA_ADDR6'" >&2; exit 64 ;; esac
case "$DATA_DIR" in /*) ;; *) echo "ERROR: TAYGA_DATA_DIR must be absolute" >&2; exit 64 ;; esac
case "$DATA_DIR" in *[!a-zA-Z0-9_./+-]*) echo "ERROR: Invalid TAYGA_DATA_DIR '$DATA_DIR'" >&2; exit 64 ;; esac
case "$TAYGA_RUNTIME_DIR" in /*) ;; *) echo "ERROR: TAYGA_RUNTIME_DIR must be absolute" >&2; exit 64 ;; esac
case "$TAYGA_RUNTIME_DIR" in *[!a-zA-Z0-9_./+-]*) echo "ERROR: Invalid TAYGA_RUNTIME_DIR '$TAYGA_RUNTIME_DIR'" >&2; exit 64 ;; esac
case "$TAYGA_WKPF_STRICT" in
  true|false|yes|no) ;;
  *)
    echo "ERROR: TAYGA_WKPF_STRICT must be true, false, yes, or no (got '$TAYGA_WKPF_STRICT')" >&2
    exit 64
    ;;
esac

case "$TAYGA_OFFLOAD" in
  off|tcp|udp|auto) ;;
  *)
    echo "ERROR: TAYGA_OFFLOAD must be 'off', 'tcp', 'udp', or 'auto' (got '$TAYGA_OFFLOAD')" >&2
    exit 64
    ;;
esac

echo "============================================================"
echo " TAYGA Unified NAT64 (Server-Side Translator RFC 6146/6147)"
echo "------------------------------------------------------------"
echo " NAT64 Prefix      : $TAYGA_PREF64"
echo " IPv4 Dynamic Pool : $TAYGA_POOL4"
echo " IPv4 Address      : $TAYGA_ADDR4"
echo " IPv6 Address      : $TAYGA_ADDR6"
echo " Workers           : $TAYGA_WORKERS"
echo " Offload Mode      : $TAYGA_OFFLOAD"
echo " Offlink MTU       : $TAYGA_OFFLINK_MTU"
echo " DNS64 Upstreams   : $DNS64_UPSTREAM"
echo " Data Directory    : $DATA_DIR"
echo "============================================================"

mkdir -p "$TAYGA_RUNTIME_DIR" "$DATA_DIR"

# Generate tayga.conf
cat > "$TAYGA_RUNTIME_DIR/tayga.conf" <<CONF_EOF
tun-device nat64
ipv4-addr ${TAYGA_ADDR4}
ipv6-addr ${TAYGA_ADDR6}
prefix ${TAYGA_PREF64}
dynamic-pool ${TAYGA_POOL4}
workers ${TAYGA_WORKERS}
offlink-mtu ${TAYGA_OFFLINK_MTU}
tun-offload ${TAYGA_OFFLOAD}
data-dir ${DATA_DIR}
wkpf-strict ${TAYGA_WKPF_STRICT}
CONF_EOF

ENABLE_DNS64="${ENABLE_DNS64:-yes}"

# Generate unbound.conf for DNS64 if enabled
if [ "$ENABLE_DNS64" = "yes" ] || [ "$ENABLE_DNS64" = "true" ]; then
  case "$DNS64_DNSSEC" in
    validate)
      if [ ! -r "$TRUST_ANCHOR_FILE" ]; then
        echo "ERROR: DNSSEC trust anchor is missing or unreadable: $TRUST_ANCHOR_FILE" >&2
        exit 1
      fi
      # Reject characters that could alter the generated Unbound configuration.
      case "$TRUST_ANCHOR_FILE" in *[!a-zA-Z0-9_./-]*) echo "ERROR: Invalid trust anchor path" >&2; exit 64;; esac
      UNBOUND_MODULES="dns64 validator iterator"
      UNBOUND_DNSSEC_BLOCK="    trust-anchor-file: \"${TRUST_ANCHOR_FILE}\"
    harden-dnssec-stripped: yes"
      ;;
    off) UNBOUND_MODULES="dns64 iterator"; UNBOUND_DNSSEC_BLOCK="" ;;
    *) echo "ERROR: DNS64_DNSSEC must be 'validate' or 'off' (got '$DNS64_DNSSEC')" >&2; exit 64 ;;
  esac
  # Never run an open recursive resolver: allow only loopback/private/ULA/
  # link-local sources unless the operator lists CIDRs explicitly.
  DNS64_ALLOW_CIDRS="${DNS64_ALLOW_CIDRS:-127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 ::1/128 fc00::/7 fe80::/10}"
  UNBOUND_ACCESS_BLOCK=""
  for cidr in $(echo "$DNS64_ALLOW_CIDRS" | tr ',' ' '); do
    case "$cidr" in
      ''|*[!0-9a-fA-F:./]*|*/|/*) echo "ERROR: invalid DNS64_ALLOW_CIDRS entry '$cidr'" >&2; exit 64 ;;
    esac
    UNBOUND_ACCESS_BLOCK="${UNBOUND_ACCESS_BLOCK}    access-control: ${cidr} allow
"
  done
  [ -n "$UNBOUND_ACCESS_BLOCK" ] || { echo "ERROR: DNS64_ALLOW_CIDRS is empty" >&2; exit 64; }
  UNBOUND_ACCESS_BLOCK="${UNBOUND_ACCESS_BLOCK%
}"
  mkdir -p "$TAYGA_RUNTIME_DIR"/unbound
  cat > "$TAYGA_RUNTIME_DIR/unbound.conf" <<CONF_EOF
server:
    verbosity: 1
    chroot: ""
    interface: 0.0.0.0
    interface: ::0
    port: 53
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes
    edns-buffer-size: 1232
    max-udp-size: 1232
${UNBOUND_ACCESS_BLOCK}
    module-config: "${UNBOUND_MODULES}"
    dns64-prefix: ${TAYGA_PREF64}
    dns64-synthall: no
${UNBOUND_DNSSEC_BLOCK}
    hide-identity: yes
    hide-version: yes
    use-syslog: no

forward-zone:
    name: "."
CONF_EOF

  # Add forward addresses to unbound.conf
  OLD_IFS="$IFS"
  IFS=","
  for upstream in $DNS64_UPSTREAM; do
    trimmed=$(echo "$upstream" | tr -d ' ')
    if [ -n "$trimmed" ]; then
      # Only IP literals with optional @port / #name; blocks config injection.
      case "$trimmed" in
        *[!0-9a-zA-Z:.@#_-]*) echo "ERROR: invalid DNS64_UPSTREAM entry '$trimmed'" >&2; exit 64 ;;
      esac
      echo "    forward-addr: $trimmed" >> "$TAYGA_RUNTIME_DIR/unbound.conf"
    fi
  done
  IFS="$OLD_IFS"
  unbound-checkconf "$TAYGA_RUNTIME_DIR/unbound.conf"
fi

# Make tunnel adapter
echo "==> Creating tunnel adapter nat64..."
/usr/sbin/tayga -c "$TAYGA_RUNTIME_DIR/tayga.conf" --mktun
ip link set dev nat64 up
ip route replace "$TAYGA_POOL4" dev nat64
ip -6 route replace "$TAYGA_PREF64" dev nat64

enable_forwarding net.ipv4.ip_forward
enable_forwarding net.ipv6.conf.all.forwarding

# Supervisor setup: manage TAYGA and optional Unbound
TAYGA_PID=""
UNBOUND_PID=""

cleanup() {
  exit_code="${1:-0}"
  echo "==> Terminating child processes (exit code $exit_code)..."
  if [ -n "$UNBOUND_PID" ] && kill -0 "$UNBOUND_PID" 2>/dev/null; then
    kill -TERM "$UNBOUND_PID" 2>/dev/null || true
  fi
  if [ -n "$TAYGA_PID" ] && kill -0 "$TAYGA_PID" 2>/dev/null; then
    kill -TERM "$TAYGA_PID" 2>/dev/null || true
  fi
  wait 2>/dev/null || true
  exit "$exit_code"
}

trap 'cleanup 0' INT TERM HUP

if [ "$ENABLE_DNS64" = "yes" ] || [ "$ENABLE_DNS64" = "true" ]; then
  echo "==> Starting Unbound DNS64..."
  /usr/sbin/unbound -d -c "$TAYGA_RUNTIME_DIR/unbound.conf" &
  UNBOUND_PID=$!
fi

TAYGA_PRIV_ARGS=""
if [ "$(id -u)" -eq 0 ] && id tayga >/dev/null 2>&1; then
  chown tayga:tayga "$DATA_DIR"
  chmod 0700 "$DATA_DIR"
  chgrp tayga "$TAYGA_RUNTIME_DIR"
  chmod 0775 "$TAYGA_RUNTIME_DIR"
  TAYGA_PRIV_ARGS="-u tayga -g tayga"
fi

echo "==> Starting TAYGA..."
# shellcheck disable=SC2086
/usr/sbin/tayga -c "$TAYGA_RUNTIME_DIR/tayga.conf" -d $TAYGA_PRIV_ARGS &
TAYGA_PID=$!

# Monitor child processes; exit with code 1 if either dies
while true; do
  if [ -n "$UNBOUND_PID" ] && ! kill -0 "$UNBOUND_PID" 2>/dev/null; then
    echo "ERROR: Unbound DNS64 exited unexpectedly" >&2
    cleanup 1
  fi
  if ! kill -0 "$TAYGA_PID" 2>/dev/null; then
    echo "ERROR: TAYGA process exited unexpectedly" >&2
    cleanup 1
  fi
  sleep 2
done
