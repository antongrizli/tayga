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

# Resolve aliases and detect conflicts
resolve_alias() {
  modern_name=$1
  modern_val=$2
  legacy_name=$3
  legacy_val=$4
  default_val=$5

  if [ -n "$modern_val" ] && [ -n "$legacy_val" ] && [ "$modern_val" != "$legacy_val" ]; then
    echo "ERROR: Conflicting values for $modern_name ('$modern_val') and legacy $legacy_name ('$legacy_val')" >&2
    exit 64
  fi

  if [ -n "$modern_val" ]; then
    echo "$modern_val"
  elif [ -n "$legacy_val" ]; then
    echo "$legacy_val"
  else
    echo "$default_val"
  fi
}

TAYGA_WORKERS_VAL=$(resolve_alias "TAYGA_WORKERS" "${TAYGA_WORKERS:-}" "CLAT_WORKERS" "${CLAT_WORKERS:-}" "3")
TAYGA_OFFLOAD_VAL=$(resolve_alias "TAYGA_OFFLOAD" "${TAYGA_OFFLOAD:-}" "CLAT_OFFLOAD" "${CLAT_OFFLOAD:-}" "auto")
TAYGA_OFFLINK_MTU_VAL=$(resolve_alias "TAYGA_OFFLINK_MTU" "${TAYGA_OFFLINK_MTU:-}" "CLAT_OFFLINK_MTU" "${CLAT_OFFLINK_MTU:-}" "1280")

TAYGA_STEERING_VAL=$(resolve_alias "TAYGA_STEERING" "${TAYGA_STEERING:-}" "CLAT_STEERING" "${CLAT_STEERING:-}" "")

validate_uint "TAYGA_WORKERS" "$TAYGA_WORKERS_VAL"
validate_uint "TAYGA_OFFLINK_MTU" "$TAYGA_OFFLINK_MTU_VAL"

if [ "$TAYGA_WORKERS_VAL" -gt 63 ]; then
  echo "ERROR: TAYGA_WORKERS must be between 0 and 63 (got $TAYGA_WORKERS_VAL)" >&2
  exit 64
fi

if [ "$TAYGA_OFFLINK_MTU_VAL" -lt 1280 ] || [ "$TAYGA_OFFLINK_MTU_VAL" -gt 1500 ]; then
  echo "ERROR: TAYGA_OFFLINK_MTU must be between 1280 and 1500 (got $TAYGA_OFFLINK_MTU_VAL)" >&2
  exit 64
fi

case "$TAYGA_OFFLOAD_VAL" in
  off|tcp|udp|auto) ;;
  *)
    echo "ERROR: TAYGA_OFFLOAD must be 'off', 'tcp', 'udp', or 'auto' (got '$TAYGA_OFFLOAD_VAL')" >&2
    exit 64
    ;;
esac

case "$TAYGA_STEERING_VAL" in
  ''|kernel|groups|flows) ;;
  *)
    echo "ERROR: TAYGA_STEERING must be 'kernel', 'groups', or 'flows' (got '$TAYGA_STEERING_VAL')" >&2
    exit 64
    ;;
esac

PREF64="${PREF64:-auto}"
UPLINK_DNS64="${UPLINK_DNS64:-${DNS64_SERVER:-}}"
FALLBACK_TO_WELL_KNOWN_PREFIX="${FALLBACK_TO_WELL_KNOWN_PREFIX:-true}"
ALLOW_PUBLIC_NAT64_FALLBACK="${ALLOW_PUBLIC_NAT64_FALLBACK:-false}"
PREF64_SOURCE="manual"

case "$TAYGA_RUNTIME_DIR" in
  /*) ;;
  *) echo "ERROR: TAYGA_RUNTIME_DIR must be absolute (got '$TAYGA_RUNTIME_DIR')" >&2; exit 64 ;;
esac
case "$TAYGA_RUNTIME_DIR" in
  *[!a-zA-Z0-9_./+-]*) echo "ERROR: Invalid TAYGA_RUNTIME_DIR '$TAYGA_RUNTIME_DIR'" >&2; exit 64 ;;
esac
case "$ALLOW_PUBLIC_NAT64_FALLBACK" in
  true|false) ;;
  *) echo "ERROR: ALLOW_PUBLIC_NAT64_FALLBACK must be 'true' or 'false' (got '$ALLOW_PUBLIC_NAT64_FALLBACK')" >&2; exit 64 ;;
esac
if [ -n "$UPLINK_DNS64" ]; then
  case "$UPLINK_DNS64" in
    *[!0-9a-fA-F:.]*) echo "ERROR: Invalid UPLINK_DNS64 '$UPLINK_DNS64'" >&2; exit 64 ;;
  esac
fi

if [ "$PREF64" = "auto" ]; then
  echo "==> Discovering NAT64 prefix (RFC 8781 RA, then RFC 7050 ipv4only.arpa)..."
  DISCOVERED=""
  DISCOVERY_SOURCE="rfc7050_discovered"
  if [ -x /usr/local/sbin/pref64-discover ]; then
    # RFC 8781: PREF64 option in Router Advertisements. Needs CAP_NET_RAW;
    # silently skipped otherwise. Set CLAT_DISCOVERY=dns64 to disable.
    if [ "${CLAT_DISCOVERY:-auto}" != "dns64" ]; then
      RA_IFACE="${UPLINK_IFACE:-$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++)if($i=="dev"){print $(i+1);exit}}')}"
      case "$RA_IFACE" in
        ''|*[!a-zA-Z0-9_.:-]*) RA_IFACE="" ;;
      esac
      if [ -n "$RA_IFACE" ]; then
        RA_JSON=$(/usr/local/sbin/pref64-discover -i "$RA_IFACE" -t 3 --ra-only --json 2>/dev/null || true)
        RA_PREFIX=$(printf '%s\n' "$RA_JSON" | sed -n 's/.*"prefix": *"\([^"]*\)".*/\1/p')
        RA_LEN=$(printf '%s\n' "$RA_JSON" | sed -n 's/.*"length": *\([0-9][0-9]*\).*/\1/p')
        RA_LIFETIME=$(printf '%s\n' "$RA_JSON" | sed -n 's/.*"lifetime": *\([0-9][0-9]*\).*/\1/p')
        if [ -n "$RA_PREFIX" ] && [ -n "$RA_LEN" ]; then
            DISCOVERED="$RA_PREFIX/$RA_LEN"
            DISCOVERY_SOURCE="rfc8781_ra"
        fi
      fi
    fi
    if [ -z "$DISCOVERED" ] && [ -n "$UPLINK_DNS64" ]; then
      echo "--> Querying uplink DNS64 server: $UPLINK_DNS64"
      DISCOVERED=$(/usr/local/sbin/pref64-discover -s "$UPLINK_DNS64" 2>/dev/null || true)
    fi
    if [ -z "$DISCOVERED" ]; then
      if [ "$ALLOW_PUBLIC_NAT64_FALLBACK" = "true" ]; then
        DISCOVERED=$(/usr/local/sbin/pref64-discover --allow-public-fallback 2>/dev/null || true)
      else
        DISCOVERED=$(/usr/local/sbin/pref64-discover 2>/dev/null || true)
      fi
    fi
  fi

  if [ -n "$DISCOVERED" ]; then
    PREF64="$DISCOVERED"
    PREF64_SOURCE="$DISCOVERY_SOURCE"
    echo "==> Discovered PREF64: $PREF64"
  else
    if [ "$FALLBACK_TO_WELL_KNOWN_PREFIX" = "true" ]; then
      echo "WARNING: RFC 7050 discovery failed. FALLBACK_TO_WELL_KNOWN_PREFIX=true: using 64:ff9b::/96 (RFC 6052)" >&2
      echo "WARNING: Well-known prefix requires end-to-end connectivity probe verification by controller." >&2
      PREF64="64:ff9b::/96"
      PREF64_SOURCE="fallback_well_known"
    else
      echo "ERROR: RFC 7050 discovery failed (DNS64 / ipv4only.arpa unreachable). Set PREF64 explicitly (e.g. PREF64=64:ff9b::/96) or enable FALLBACK_TO_WELL_KNOWN_PREFIX=true." >&2
      echo "--> Backing off 10s before exit to prevent rapid restart loops..." >&2
      sleep 10
      exit 1
    fi
  fi
fi

# Validate prefix length if format is prefix/len
case "$PREF64" in
  ''|*[!0-9a-fA-F:./]*)
    echo "ERROR: Invalid characters in PREF64 '$PREF64'." >&2
    exit 64
    ;;
esac
case "$PREF64" in
  */32|*/40|*/48|*/56|*/64|*/96) ;;
  *)
    echo "ERROR: Unsupported or invalid PREF64 '$PREF64'. Prefix length must be 32, 40, 48, 56, 64, or 96." >&2
    exit 64
    ;;
esac

TUN="clat"
V4_CLIENT="${CLAT_V4_CLIENT:-192.0.0.1}"
V4_TAYGA="${CLAT_V4_TAYGA:-192.0.0.2}"
V4_HOST="${CLAT_V4_HOST:-192.0.0.3}"
V6_CLIENT="${CLAT_V6_CLIENT:-fd9b:64:1:ff::10}"
V6_TAYGA="${CLAT_V6_TAYGA:-fd9b:64:1:ff::11}"
V6_HOST="${CLAT_V6_HOST:-fd9b:64:1:ff::12}"
ROUTER4="${ROUTER4:-172.31.64.1}"

for v4_val in "$V4_CLIENT" "$V4_TAYGA" "$V4_HOST" "$ROUTER4"; do
  case "$v4_val" in
    ''|*[!0-9.]*) echo "ERROR: Invalid IPv4 address '$v4_val'" >&2; exit 64 ;;
  esac
done
for v6_val in "$V6_CLIENT" "$V6_TAYGA" "$V6_HOST"; do
  case "$v6_val" in
    ''|*[!0-9a-fA-F:]*) echo "ERROR: Invalid IPv6 address '$v6_val'" >&2; exit 64 ;;
  esac
  case "$v6_val" in
    *:*) ;;
    *) echo "ERROR: Invalid IPv6 address '$v6_val'" >&2; exit 64 ;;
  esac
done
if [ -n "${CLAT_UPLINK_IF:-}" ]; then
  case "$CLAT_UPLINK_IF" in
    *[!a-zA-Z0-9_.:-]*) echo "ERROR: Invalid CLAT_UPLINK_IF '$CLAT_UPLINK_IF'" >&2; exit 64 ;;
  esac
fi
if [ -n "${CLAT_WORKER_AFFINITY:-}" ]; then
  case "$CLAT_WORKER_AFFINITY" in
    *[!0-9a-zA-Z,-]*) echo "ERROR: Invalid CLAT_WORKER_AFFINITY '$CLAT_WORKER_AFFINITY'" >&2; exit 64 ;;
  esac
fi

# Determine uplink interface towards RouterOS gateway
UPLINK_IF="${CLAT_UPLINK_IF:-}"
if [ -z "$UPLINK_IF" ]; then
  UPLINK_IF=$(ip route get "$ROUTER4" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1 || true)
fi
if [ -z "$UPLINK_IF" ]; then
  # Fallback to default route dev or first non-lo dev
  UPLINK_IF=$(ip route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1 || true)
fi
if [ -z "$UPLINK_IF" ]; then
  UPLINK_IF=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2}' | head -n 1 || true)
fi

if [ -z "$UPLINK_IF" ] || ! ip link show dev "$UPLINK_IF" >/dev/null 2>&1; then
  echo "ERROR: Cannot determine uplink interface for router $ROUTER4" >&2
  exit 1
fi
case "$UPLINK_IF" in
  *[!a-zA-Z0-9_.:-]*) echo "ERROR: Invalid uplink interface '$UPLINK_IF'" >&2; exit 64 ;;
esac

echo "============================================================"
echo " TAYGA Unified CLAT (Customer-Side Translator RFC 6877)"
echo "------------------------------------------------------------"
echo " Uplink Interface  : $UPLINK_IF (Router: $ROUTER4)"
echo " NAT64 Prefix      : $PREF64"
echo " Workers           : $TAYGA_WORKERS_VAL"
echo " Offload Mode      : $TAYGA_OFFLOAD_VAL"
echo " Offlink MTU       : $TAYGA_OFFLINK_MTU_VAL"
echo " IPv4 Map          : $V4_CLIENT <-> $V6_CLIENT"
echo " TAYGA Addresses   : v4=$V4_TAYGA, v6=$V6_TAYGA"
echo " Host Addresses    : v4=$V4_HOST, v6=$V6_HOST"
echo "============================================================"

# Preserve the requested mode. TAYGA negotiates capabilities on the actual
# device and all worker queues; a separate probe cannot decide that outcome.
echo "==> TAYGA will negotiate TUN offload at startup (requested: $TAYGA_OFFLOAD_VAL)"

# Configure GRO on uplink interface if requested and ethtool is present
if [ "$TAYGA_OFFLOAD_VAL" != "off" ] && command -v ethtool >/dev/null 2>&1; then
  echo "==> Configuring GRO on $UPLINK_IF..."
  ethtool -K "$UPLINK_IF" gro on 2>/dev/null || echo "Note: ethtool GRO toggle not supported on $UPLINK_IF (continuing)"
fi

# Generate "$TAYGA_RUNTIME_DIR/clat.conf"
mkdir -p "$TAYGA_RUNTIME_DIR"
cat > "$TAYGA_RUNTIME_DIR/clat.conf" <<CONF_EOF
tun-device ${TUN}
ipv4-addr ${V4_TAYGA}
ipv6-addr ${V6_TAYGA}
prefix ${PREF64}
map ${V4_CLIENT} ${V6_CLIENT}
workers ${TAYGA_WORKERS_VAL}
offlink-mtu ${TAYGA_OFFLINK_MTU_VAL}
tun-offload ${TAYGA_OFFLOAD_VAL}
CONF_EOF

if [ -n "$TAYGA_STEERING_VAL" ]; then
  echo "tun-steering ${TAYGA_STEERING_VAL}" >> "$TAYGA_RUNTIME_DIR/clat.conf"
fi

if [ -n "${CLAT_WORKER_AFFINITY:-}" ]; then
  echo "worker-affinity ${CLAT_WORKER_AFFINITY}" >> "$TAYGA_RUNTIME_DIR/clat.conf"
fi

if [ "$TAYGA_STEERING_VAL" = "groups" ] || [ "$TAYGA_STEERING_VAL" = "flows" ]; then
  echo "tun-up on" >> "$TAYGA_RUNTIME_DIR/clat.conf"
  echo "tun-ip ${V4_HOST}/32" >> "$TAYGA_RUNTIME_DIR/clat.conf"
  echo "tun-ip ${V6_HOST}/128" >> "$TAYGA_RUNTIME_DIR/clat.conf"
  echo "tun-route 0.0.0.0/0" >> "$TAYGA_RUNTIME_DIR/clat.conf"
  echo "tun-route ${V6_CLIENT}/128" >> "$TAYGA_RUNTIME_DIR/clat.conf"
fi

# Set up TUN adapter and routes
echo "==> Setting up TUN device $TUN and routing table..."
if [ "$TAYGA_STEERING_VAL" != "groups" ] && [ "$TAYGA_STEERING_VAL" != "flows" ]; then
  /usr/sbin/tayga -c "$TAYGA_RUNTIME_DIR/clat.conf" --mktun
  ip link set "$TUN" up
  ip addr replace "$V4_HOST/32" dev "$TUN"
  ip -6 addr replace "$V6_HOST/128" dev "$TUN"
  ip -6 route replace "$V6_CLIENT/128" dev "$TUN"
  ip route replace default dev "$TUN"
fi
ip route replace "$V4_CLIENT/32" via "$ROUTER4" dev "$UPLINK_IF"

enable_forwarding net.ipv4.ip_forward
enable_forwarding net.ipv6.conf.all.forwarding

cat > "$TAYGA_RUNTIME_DIR/clat-info.json" <<INFO_EOF
{
  "mode": "clat",
  "pref64": "${PREF64}",
  "pref64_source": "${PREF64_SOURCE}",
  "uplink_interface": "${UPLINK_IF}",
  "router4": "${ROUTER4}",
  "workers": ${TAYGA_WORKERS_VAL},
  "offload_requested": "${TAYGA_OFFLOAD_VAL}",
  "offlink_mtu": ${TAYGA_OFFLINK_MTU_VAL},
  "started_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
INFO_EOF

TAYGA_PRIV_ARGS=""
if [ "$(id -u)" -eq 0 ] && id tayga >/dev/null 2>&1; then
  chgrp tayga "$TAYGA_RUNTIME_DIR"
  chmod 0775 "$TAYGA_RUNTIME_DIR"
  TAYGA_PRIV_ARGS="-u tayga -g tayga"
fi

if [ "$PREF64_SOURCE" = rfc8781_ra ]; then
  printf '# installer-pref64-interface %s\n' "$RA_IFACE" >> "$TAYGA_RUNTIME_DIR/clat.conf"
  # Hand over what was just learned (prefix + remaining lifetime) so the supervisor
  # starts the translator at once instead of waiting for a second Router Advertisement.
  set -- --runtime-dir "$TAYGA_RUNTIME_DIR"
  if [ -n "${RA_LIFETIME:-}" ] && [ "$RA_LIFETIME" -gt 0 ]; then
    set -- "$@" --initial-prefix "$PREF64" --initial-lifetime "$RA_LIFETIME"
  fi
  # shellcheck disable=SC2086
  exec /usr/local/sbin/pref64-discover --supervise-ra "$TAYGA_RUNTIME_DIR/clat.conf" "$@" -- /usr/sbin/tayga -c "$TAYGA_RUNTIME_DIR/clat.conf" -d $TAYGA_PRIV_ARGS
fi

echo "==> Launching TAYGA daemon in foreground..."
# shellcheck disable=SC2086
exec /usr/sbin/tayga -c "$TAYGA_RUNTIME_DIR/clat.conf" -d $TAYGA_PRIV_ARGS
