#!/bin/sh
# Linux and FreeBSD network lifecycle for installer-generated profiles.
set -eu
case ":${PATH:-}:" in *:/usr/local/sbin:*) ;; *) PATH="${PATH:-/sbin:/bin:/usr/sbin:/usr/bin}:/usr/local/sbin:/usr/local/bin"; export PATH ;; esac
fail() { echo "ERROR: $*" >&2; exit 1; }
[ "$#" -eq 2 ] || fail 'Usage: tayga-net-ctl up|down CONFIG'
action=$1
config=$2
os=$(uname -s)
case "$os" in Linux|FreeBSD) ;; *) fail 'Network activation requires Linux or FreeBSD' ;; esac
[ "$(id -u)" -eq 0 ] || fail 'Network activation requires root'
get() { awk -v key="$1" '$1 == key { if (NF != 2 || seen++) exit 1; value=$2 } END { print value }' "$config"; }
dev=$(get tun-device)
mode=$(awk '$1=="#" && $2=="installer-mode" {print $3}' "$config")
if [ -z "$mode" ]; then mode=$dev; fi
case "$mode" in clat|nat64|siit) ;; *) fail 'Expected an installer-generated profile' ;; esac
case "$dev" in
    clat|nat64|siit) ;;
    tun[0-9]*)
        case "${dev#tun}" in ''|*[!0-9]*|?????*) fail 'Expected an installer-generated tun-device' ;; esac
        ;;
    *) fail 'Expected an installer-generated tun-device' ;;
esac
state=${TAYGA_NET_STATE:-/run/tayga-installer}
case "$state" in /*) ;; *) fail 'State directory must be absolute' ;; esac
umask 077
mkdir -p "$state"
[ -d "$state" ] && [ ! -L "$state" ] || fail 'State directory must not be a symlink'
# test -O is supported by dash, BusyBox ash and FreeBSD sh.
# shellcheck disable=SC3067
[ -O "$state" ] || fail 'State directory must be owned by root'
# stat(1) is not portable across the supported shells' userlands.
# shellcheck disable=SC2012
case "$(ls -ld "$state" | awk '{print substr($1,1,1) substr($1,6,1) substr($1,9,1)}')" in
    d--) ;;
    *) fail 'State directory must not be group- or world-writable' ;;
esac
lock=$state/operation.lock
mkdir "$lock" 2>/dev/null || fail 'Another network operation is in progress'
trap 'rmdir "$lock"' 0
journal=$state/$dev.undo
record_undo() {
    tab=$(printf '\t')
    first=1
    line=
    for arg in "$@"; do
        case "$arg" in
            *"$tab"*|*'
'*) fail 'Invalid control character in undo record' ;;
        esac
        if [ "$first" = 1 ]; then
            line=$arg
            first=0
        else
            line="$line$tab$arg"
        fi
    done
    printf '%s\n' "$line" >> "$journal"
}
run_undo_line() {
    tab=$(printf '\t')
    old_ifs=$IFS
    IFS=$tab
    set -f
    # shellcheck disable=SC2086
    set -- $1
    set +f
    IFS=$old_ifs
    [ "$#" -ge 1 ] || return 1
    op=$1
    shift
    case "$op" in
        rm_file)
            [ "$#" -eq 1 ] || return 1
            case "$1" in "$state/$dev.runtime."*) ;; *) return 1 ;; esac
            case "$1" in *..*) return 1 ;; esac
            [ ! -L "$1" ] || return 1
            rm -f "$1"
            ;;
        bsd_destroy_tun)
            [ "$#" -eq 2 ] || return 1
            case "$1" in "$dev") ;; *) return 1 ;; esac
            case "$2" in "$state/$dev.runtime."*) ;; *) return 1 ;; esac
            ifconfig "$1" destroy 2>/dev/null || tayga --config "$2" --rmtun
            ;;
        linux_del_link)
            [ "$#" -eq 1 ] && [ "$1" = "$dev" ] || return 1
            ip link delete dev "$1"
            ;;
        sysctl_set)
            [ "$#" -eq 2 ] || return 1
            case "$1" in ''|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
            case "$2" in ''|*[!0-9]*) return 1 ;; esac
            sysctl -w "$1=$2" >/dev/null
            ;;
        bsd_del_route4)
            [ "$#" -eq 1 ] || return 1
            route delete -net "$1" >/dev/null 2>&1 || :
            ;;
        bsd_del_route6)
            [ "$#" -eq 1 ] || return 1
            route delete -inet6 "$1" >/dev/null 2>&1 || :
            ;;
        linux_del_route)
            [ "$#" -ge 2 ] || return 1
            case "$1" in -4|-6) ;; *) return 1 ;; esac
            fam=$1; dest=$2; shift 2
            for tok in "$dest" "$@"; do
                case "$tok" in ''|*[!a-zA-Z0-9_.:/-]*) return 1 ;; esac
            done
            ip "$fam" route del "$dest" "$@"
            ;;
        ipt_del_chain)
            [ "$#" -eq 3 ] || return 1
            case "$1" in iptables|ip6tables) ;; *) return 1 ;; esac
            case "$2" in filter|mangle|nat) ;; *) return 1 ;; esac
            case "$3" in "TAYGA_SFX_$dev") ;; *) return 1 ;; esac
            "$1" -w -t "$2" -F "$3" && "$1" -w -t "$2" -X "$3"
            ;;
        ipt_del_jump)
            [ "$#" -eq 4 ] || return 1
            case "$1" in iptables|ip6tables) ;; *) return 1 ;; esac
            case "$2" in filter|mangle|nat) ;; *) return 1 ;; esac
            case "$3" in FORWARD|POSTROUTING|OUTPUT) ;; *) return 1 ;; esac
            case "$4" in "TAYGA_SFX_$dev") ;; *) return 1 ;; esac
            "$1" -w -t "$2" -D "$3" -j "$4"
            ;;
        ipt_del_output_mangle)
            [ "$#" -eq 1 ] && [ "$1" = "$dev" ] || return 1
            iptables -w -t mangle -D OUTPUT -j "TAYGA_SFX_$1"
            ;;
        fwd_rm_iface)
            [ "$#" -eq 1 ] && [ "$1" = "$dev" ] || return 1
            firewall-cmd --zone=drop --remove-interface="$1" >/dev/null 2>&1 || :
            ;;
        fwd_rm_direct)
            [ "$#" -ge 5 ] || return 1
            firewall-cmd --direct --remove-rule "$@" >/dev/null 2>&1 || :
            ;;
        fwd_rm_masq)
            [ "$#" -eq 2 ] || return 1
            case "$1" in ''|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
            case "$2" in ''|*[!0-9./]*) return 1 ;; esac
            firewall-cmd --zone="$1" --remove-rich-rule="rule family='ipv4' source address='$2' masquerade" >/dev/null 2>&1 || :
            ;;
        nft_del_table)
            [ "$#" -eq 1 ] && [ "$1" = "tayga_sfx_$dev" ] || return 1
            nft delete table inet "$1"
            ;;
        bsd_kldunload_pf)
            [ "$#" -eq 0 ] || return 1
            kldunload pf >/dev/null 2>&1 || :
            ;;
        bsd_pf_disable)
            [ "$#" -eq 0 ] || return 1
            pfctl -d >/dev/null 2>&1 || :
            ;;
        bsd_pf_kill_label)
            [ "$#" -eq 1 ] && [ "$1" = "$dev" ] || return 1
            pfctl -M -k label -k "tayga_sfx-$1" >/dev/null 2>&1 || :
            ;;
        bsd_pf_flush_state)
            [ "$#" -eq 1 ] && [ "$1" = "$dev" ] || return 1
            pfctl -M -i "$1" -Fs >/dev/null 2>&1 || :
            ;;
        bsd_pf_flush_anchor)
            [ "$#" -eq 1 ] && [ "$1" = "$dev" ] || return 1
            pfctl -a "tayga_sfx/$1" -F rules >/dev/null 2>&1 && pfctl -a "tayga_sfx/$1" -F nat >/dev/null 2>&1 || :
            ;;
        bsd_del_alias6)
            [ "$#" -eq 2 ] || return 1
            case "$1" in ''|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
            case "$2" in ''|*[!0-9a-fA-F:]*) return 1 ;; esac
            ifconfig "$1" inet6 "$2" -alias >/dev/null 2>&1 || :
            ;;
        bsd_del_ndp)
            [ "$#" -eq 1 ] || return 1
            case "$1" in ''|*[!0-9a-fA-F:]*) return 1 ;; esac
            ndp -d "$1" >/dev/null 2>&1 || :
            ;;
        linux_del_proxy_ndp)
            [ "$#" -eq 2 ] || return 1
            case "$1" in ''|*[!0-9a-fA-F:]*) return 1 ;; esac
            case "$2" in ''|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
            ip -6 neigh del proxy "$1" dev "$2"
            ;;
        *)
            return 1
            ;;
    esac
}
rollback() {
    if [ -f "$journal" ]; then
        while [ -s "$journal" ]; do
            undo=$(tail -n 1 "$journal")
            run_undo_line "$undo" || return 1
            sed '$d' "$journal" > "$lock/undo"
            mv "$lock/undo" "$journal"
        done
        rm -f "$journal" "$lock/undo"
    fi
}
case "$action" in
    down) rollback; exit ;;
    up)
        for active in "$state"/*.undo; do
            [ ! -e "$active" ] || fail 'A managed profile is already active; run down before up'
        done
        ;;
    *) fail 'Expected up or down' ;;
esac
command -v tayga >/dev/null || fail 'tayga is required'
firewall=$(awk '$1=="#" && $2=="installer-firewall" {print $3}' "$config")
firewall=${firewall:-auto}
if [ "$os" = FreeBSD ]; then
    command -v ifconfig >/dev/null || fail 'ifconfig is required'
    command -v route >/dev/null || fail 'route is required'
    case "$firewall" in auto|pf) firewall=pf ;; *) fail 'FreeBSD requires the pf firewall backend' ;; esac
    command -v pfctl >/dev/null || fail 'pfctl is required'
else
    command -v ip >/dev/null || fail 'iproute2 is required'
    if [ "$firewall" = auto ]; then
        if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
            firewall=firewalld
        elif command -v iptables >/dev/null && command -v ip6tables >/dev/null; then
            firewall=iptables
        else
            firewall=nft
        fi
    fi
    case "$firewall" in
        iptables)
            if ! command -v iptables >/dev/null || ! command -v ip6tables >/dev/null; then fail 'iptables and ip6tables are required'; fi
            ;;
        nft) command -v nft >/dev/null || fail 'nft is required' ;;
        firewalld)
            command -v firewall-cmd >/dev/null || fail 'firewall-cmd is required'
            firewall-cmd --state >/dev/null 2>&1 || fail 'firewalld is not running'
            ;;
        *) fail 'Invalid firewall backend' ;;
    esac
fi
if [ "$os" = FreeBSD ]; then
    ifconfig "$dev" >/dev/null 2>&1 && fail "Interface $dev already exists"
else
    ip link show dev "$dev" >/dev/null 2>&1 && fail "Interface $dev already exists"
fi
pref64=$(get prefix)
addr6=$(get ipv6-addr)
pool=$(get dynamic-pool)
mtu=$(get offlink-mtu)
case "$mtu" in ''|*[!0-9]*|????????*) fail 'Invalid offlink-mtu' ;; esac
if [ "$mtu" -lt 1280 ] || [ "$mtu" -gt 65535 ]; then fail 'Invalid offlink-mtu'; fi
for token in "$pref64" "$addr6" "$pool"; do
    case "$token" in *[!0-9a-fA-F:./]*) fail 'Invalid profile address token' ;; esac
done
if [ -z "$pref64" ] || [ -z "$addr6" ]; then fail 'Missing profile addresses'; fi
address_mode=$(awk '$1=="#" && $2=="installer-clat-address-mode" {print $3}' "$config")
address_mode=${address_mode:-routed}
nat66_address=$(awk '$1=="#" && $2=="installer-nat66-address" {print $3}' "$config")
case "$address_mode" in routed) ;; proxy-ndp|nat66)
    if [ "$mode" != clat ]; then fail 'Address adaptation requires CLAT'; fi
    if [ "$os" = FreeBSD ]; then
        case "$firewall" in pf) ;; *) fail 'FreeBSD address adaptation requires pf' ;; esac
    else
        case "$firewall" in iptables|nft|firewalld) ;; *) fail 'Address adaptation requires iptables, nft, or firewalld' ;; esac
    fi
    ;;
    *) fail 'Invalid CLAT address mode' ;;
esac
case "$nat66_address" in *[!0-9a-fA-F:]*) fail 'Invalid NAT66 address' ;; esac
# Full daemon validation occurs before the first network mutation in --mktun.
: > "$journal"
committed=no
cleanup() {
    if [ "$committed" != yes ]; then rollback || echo 'Rollback incomplete; run down again' >&2; fi
    rm -f "$lock/undo" "$lock/rules.nft" "$lock/rules.pf" "$lock/root.pf"
    rmdir "$lock"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM
# Keep a controller-owned configuration until the last undo operation. A
# supervisor's private snapshot may disappear before ExecStopPost runs.
runtime_config=$(mktemp "$state/$dev.runtime.XXXXXXXX")
record_undo rm_file "$runtime_config"
cp "$config" "$runtime_config"
chmod 600 "$runtime_config"
# Validate/create TUN first; failure never removes a pre-existing interface.
tayga --config "$runtime_config" --mktun
if [ "$os" = FreeBSD ]; then
    record_undo bsd_destroy_tun "$dev" "$runtime_config"
    ifconfig "$dev" mtu "$mtu" up
else
    record_undo linux_del_link "$dev"
    ip link set dev "$dev" mtu "$mtu" up
fi
if [ "$mode" = nat64 ]; then
    # The daemon's ICMP identity is reserved in its address map. Host-originated
    # probes need a separate IPv6 source to receive a dynamic IPv4 mapping.
    source6=$(awk '$1=="#" && $2=="installer-source6" {print $3}' "$config")
    source6=${source6:-fd64::1}
    case "$source6" in *[!0-9a-fA-F:]*|'') fail 'Invalid NAT64 host source address' ;; esac
    [ "$source6" != "$addr6" ] || fail 'NAT64 host source must differ from daemon identity'
    target_addr6=$source6
else
    target_addr6=$addr6
fi
if [ "$os" = FreeBSD ]; then
    # A proxy-mode daemon identity belongs to the uplink; only the translated
    # CLAT address is forwarded into TUN. Assign it in the owned proxy block.
    if [ "$mode" != clat ] || [ "$address_mode" != proxy-ndp ]; then
        ifconfig "$dev" inet6 "$target_addr6/128" up
    else
        ifconfig "$dev" inet6 -ifdisabled up
    fi
else
    ip -6 addr add "$target_addr6/128" dev "$dev"
fi
set_sysctl() {
    key=$1
    desired=$2
    previous=$(sysctl -n "$key")
    case "$previous" in ''|*[!0-9]*) fail 'Unexpected sysctl value' ;; esac
    if [ "$previous" != "$desired" ]; then
        sysctl -w "$key=$desired" >/dev/null
        record_undo sysctl_set "$key" "$previous"
    fi
}
if [ "$os" = FreeBSD ]; then
    uplink6=$(route -n get -inet6 default 2>/dev/null | awk '$1=="interface:" {print $2}')
    if [ -z "$uplink6" ] && command -v rtsol >/dev/null 2>&1; then
        for iface in $(ifconfig -l 2>/dev/null || :); do
            case "$iface" in lo*|tun*|tap*|bridge*) continue ;; esac
            rtsol "$iface" >/dev/null 2>&1 || :
        done
        uplink6=$(route -n get -inet6 default 2>/dev/null | awk '$1=="interface:" {print $2}')
    fi
    if [ -z "$uplink6" ]; then
        uplink6=$(route -n get default 2>/dev/null | awk '$1=="interface:" {print $2}')
    fi
    if [ -z "$uplink6" ]; then
        for iface in $(ifconfig -l 2>/dev/null || :); do
            case "$iface" in lo*|tun*|tap*|bridge*) continue ;; esac
            uplink6=$iface
            break
        done
    fi
    case "$uplink6" in ''|*[!a-zA-Z0-9_.:-]*) fail 'An IPv6 default-route interface is required' ;; esac
    set_sysctl net.inet6.ip6.accept_rtadv 1
    set_sysctl net.inet.ip.forwarding 1
    set_sysctl net.inet6.ip6.forwarding 1
else
    uplink6=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++)if($i=="dev"){print $(i+1);exit}}')
    if [ -z "$uplink6" ]; then
        uplink6=$(ip route show default 2>/dev/null | awk '{for(i=1;i<NF;i++)if($i=="dev"){print $(i+1);exit}}')
    fi
    case "$uplink6" in ''|*[!a-zA-Z0-9_.:-]*) fail 'An IPv6 default-route interface is required' ;; esac
    set_sysctl net.ipv6.conf.all.accept_ra 2
    set_sysctl "net.ipv6.conf.$uplink6.accept_ra" 2
    set_sysctl net.ipv4.ip_forward 1
    set_sysctl net.ipv6.conf.all.forwarding 1
fi
add_route() {
    family=$1; destination=$2; shift 2
    if [ "$os" = FreeBSD ]; then
        case "$family" in
            -4)
                route add -net "$destination" "$@"
                record_undo bsd_del_route4 "$destination"
                ;;
            -6)
                route add -inet6 "$destination" "$@"
                record_undo bsd_del_route6 "$destination"
                ;;
        esac
    else
        ip "$family" route add "$destination" "$@"
        record_undo linux_del_route "$family" "$destination" "$@"
    fi
}
fw_chain() {
    tool=$1; table=$2; parent=$3
    chain=TAYGA_SFX_$dev
    "$tool" -w -t "$table" -N "$chain"
    record_undo ipt_del_chain "$tool" "$table" "$chain"
    "$tool" -w -t "$table" -I "$parent" 1 -j "$chain"
    record_undo ipt_del_jump "$tool" "$table" "$parent" "$chain"
}
fw_accept6() {
    fw_chain ip6tables filter FORWARD
    if [ "$mode" = nat64 ] || [ "$mode" = siit ]; then
        ip6tables -w -t filter -A "$chain" -o "$dev" -d "$1" -j ACCEPT
        if [ "$mode" = siit ]; then
            ip6tables -w -t filter -A "$chain" -i "$dev" -s "$1" -j ACCEPT
        else
            ip6tables -w -t filter -A "$chain" -i "$dev" -s "$1" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        fi
    else
        ip6tables -w -t filter -A "$chain" -i "$dev" -o "$uplink6" -s "$1" -j ACCEPT
        ip6tables -w -t filter -A "$chain" -i "$uplink6" -o "$dev" -d "$1" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    fi
}
if [ "$firewall" = iptables ]; then
    fw_chain iptables mangle FORWARD
    iptables -w -t mangle -A "$chain" -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    fw_chain ip6tables mangle FORWARD
    ip6tables -w -t mangle -A "$chain" -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
elif [ "$firewall" = firewalld ]; then
    firewall-cmd --zone=drop --add-interface="$dev"
    record_undo fwd_rm_iface "$dev"
    firewall-cmd --direct --add-rule ipv4 filter INPUT 0 -i "$dev" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    record_undo fwd_rm_direct ipv4 filter INPUT 0 -i "$dev" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    firewall-cmd --direct --add-rule ipv4 filter INPUT 1 -i "$dev" -j DROP
    record_undo fwd_rm_direct ipv4 filter INPUT 1 -i "$dev" -j DROP
    firewall-cmd --direct --add-rule ipv6 filter INPUT 0 -i "$dev" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    record_undo fwd_rm_direct ipv6 filter INPUT 0 -i "$dev" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    firewall-cmd --direct --add-rule ipv6 filter INPUT 1 -i "$dev" -j DROP
    record_undo fwd_rm_direct ipv6 filter INPUT 1 -i "$dev" -j DROP
    firewall-cmd --direct --add-rule ipv4 mangle FORWARD 0 -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    record_undo fwd_rm_direct ipv4 mangle FORWARD 0 -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    firewall-cmd --direct --add-rule ipv6 mangle FORWARD 0 -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    record_undo fwd_rm_direct ipv6 mangle FORWARD 0 -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
fi
fw_firewalld() {
    wan_zone=$(firewall-cmd --get-zone-of-interface="$wan" 2>/dev/null || :)
    [ -n "$wan_zone" ] || wan_zone=$(firewall-cmd --get-default-zone 2>/dev/null || echo public)
    case "$wan_zone" in ''|*[!a-zA-Z0-9_.:-]*) wan_zone=public ;; esac
    firewall-cmd --direct --add-rule ipv4 filter FORWARD 0 -i "$dev" -o "$wan" -s "$pool" -j ACCEPT
    record_undo fwd_rm_direct ipv4 filter FORWARD 0 -i "$dev" -o "$wan" -s "$pool" -j ACCEPT
    if [ "$mode" = siit ]; then
        firewall-cmd --direct --add-rule ipv4 filter FORWARD 0 -i "$wan" -o "$dev" -d "$pool" -j ACCEPT
        record_undo fwd_rm_direct ipv4 filter FORWARD 0 -i "$wan" -o "$dev" -d "$pool" -j ACCEPT
    else
        firewall-cmd --direct --add-rule ipv4 filter FORWARD 0 -i "$wan" -o "$dev" -d "$pool" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        record_undo fwd_rm_direct ipv4 filter FORWARD 0 -i "$wan" -o "$dev" -d "$pool" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        firewall-cmd --zone="$wan_zone" --add-rich-rule="rule family='ipv4' source address='$pool' masquerade"
        record_undo fwd_rm_masq "$wan_zone" "$pool"
    fi
    firewall-cmd --direct --add-rule ipv6 filter FORWARD 0 -o "$dev" -d "$pref64" -j ACCEPT
    record_undo fwd_rm_direct ipv6 filter FORWARD 0 -o "$dev" -d "$pref64" -j ACCEPT
    if [ "$mode" = siit ]; then
        firewall-cmd --direct --add-rule ipv6 filter FORWARD 0 -i "$dev" -s "$pref64" -j ACCEPT
        record_undo fwd_rm_direct ipv6 filter FORWARD 0 -i "$dev" -s "$pref64" -j ACCEPT
    else
        firewall-cmd --direct --add-rule ipv6 filter FORWARD 0 -i "$dev" -s "$pref64" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        record_undo fwd_rm_direct ipv6 filter FORWARD 0 -i "$dev" -s "$pref64" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    fi
}
fw_nft() {
    table=tayga_sfx_$dev
    if nft list table inet "$table" >/dev/null 2>&1; then fail 'Owned nftables table already exists'; fi
    {
        printf 'table inet %s {\n' "$table"
        printf 'chain clamp_forward { type filter hook forward priority -150; policy accept; oifname "%s" tcp flags syn tcp option maxseg size set rt mtu; }\n' "$dev"
        if [ "$mode" = clat ]; then
            printf 'chain clamp_output { type route hook output priority -150; policy accept; meta nfproto ipv4 oifname "%s" tcp flags syn tcp option maxseg size set rt mtu; }\n' "$dev"
        fi
        printf 'chain forward { type filter hook forward priority -1; policy accept;\n'
        if [ "$mode" = nat64 ] || [ "$mode" = siit ]; then
            printf 'iifname "%s" oifname "%s" ip saddr %s accept\n' "$dev" "$wan" "$pool"
            if [ "$mode" = siit ]; then
                printf 'iifname "%s" oifname "%s" ip daddr %s accept\n' "$wan" "$dev" "$pool"
            else
                printf 'iifname "%s" oifname "%s" ip daddr %s ct state established,related accept\n' "$wan" "$dev" "$pool"
            fi
            printf 'oifname "%s" ip6 daddr %s accept\n' "$dev" "$pref64"
            if [ "$mode" = siit ]; then
                printf 'iifname "%s" ip6 saddr %s accept\n' "$dev" "$pref64"
            else
                printf 'iifname "%s" ip6 saddr %s ct state established,related accept\n' "$dev" "$pref64"
            fi
        else
            printf 'iifname "%s" oifname "%s" ip6 saddr %s accept\n' "$dev" "$uplink6" "$clat6"
            printf 'iifname "%s" oifname "%s" ip6 daddr %s ct state established,related accept\n' "$uplink6" "$dev" "$clat6"
        fi
        printf '}\n'
        if [ "$mode" = clat ] && [ "$address_mode" = nat66 ]; then
            printf 'chain nat66 { type nat hook postrouting priority 100; policy accept; oifname "%s" ip6 saddr { %s, %s } ip6 daddr %s snat ip6 to %s; }\n' "$uplink6" "$clat6" "$addr6" "$pref64" "$nat66_address"
        fi
        if [ "$mode" = nat64 ]; then
            printf 'chain postrouting { type nat hook postrouting priority 100; policy accept; oifname "%s" ip saddr %s masquerade; }\n' "$wan" "$pool"
        fi
        printf '}\n'
    } > "$lock/rules.nft"
    nft -f "$lock/rules.nft"
    record_undo nft_del_table "$table"
    rm -f "$lock/rules.nft"
}
fw_pf() {
    if [ ! -c /dev/pf ]; then
        kldload pf || fail 'Failed to load pf kernel module'
        record_undo bsd_kldunload_pf
    fi
    if ! pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; then
        pfctl -e || fail 'Failed to enable pf'
        record_undo bsd_pf_disable
    fi
    # pfctl -sn/-sr are not a complete PF configuration export. Reloading
    # their output resets global options and can discard administrative state.
    # Only load our child anchor; root calls must be provisioned by its owner.
    pfctl -sn | grep -q 'nat-anchor "tayga_sfx/\*"' ||
        fail 'Configure PF root nat-anchor "tayga_sfx/*" before activation'
    pfctl -sr | grep -q 'anchor "tayga_sfx/\*"' ||
        fail 'Configure PF root anchor "tayga_sfx/*" before activation'
    mss=$(( mtu - 40 ))
    label="tayga_sfx-$dev"
    {
        printf 'scrub on %s proto tcp all max-mss %d\n' "$dev" "$mss"
        if [ "$mode" = nat64 ]; then
            printf 'nat on %s inet from %s to any -> (%s)\n' "$wan" "$pool" "$wan"
            printf 'pass in quick on %s inet from %s to any keep state label "%s"\n' "$dev" "$pool" "$label"
            printf 'pass out quick on %s inet from %s to any keep state label "%s"\n' "$wan" "$pool" "$label"
            printf 'pass in quick on %s inet6 from any to %s keep state label "%s"\n' "$wan" "$pref64" "$label"
            printf 'pass out quick on %s inet6 from any to %s keep state label "%s"\n' "$dev" "$pref64" "$label"
        elif [ "$mode" = siit ]; then
            printf 'pass in quick on %s inet from %s to any keep state label "%s"\n' "$dev" "$pool" "$label"
            printf 'pass out quick on %s inet from %s to any keep state label "%s"\n' "$wan" "$pool" "$label"
            printf 'pass in quick on %s inet from any to %s keep state label "%s"\n' "$wan" "$pool" "$label"
            printf 'pass out quick on %s inet from any to %s keep state label "%s"\n' "$dev" "$pool" "$label"
            printf 'pass in quick on %s inet6 from %s to any keep state label "%s"\n' "$dev" "$pref64" "$label"
            printf 'pass out quick on %s inet6 from %s to any keep state label "%s"\n' "$wan" "$pref64" "$label"
            printf 'pass in quick on %s inet6 from any to %s keep state label "%s"\n' "$wan" "$pref64" "$label"
            printf 'pass out quick on %s inet6 from any to %s keep state label "%s"\n' "$dev" "$pref64" "$label"
        elif [ "$mode" = clat ]; then
            if [ "$address_mode" = nat66 ]; then
                printf 'nat on %s inet6 from { %s, %s } to %s -> %s\n' "$uplink6" "$clat6" "$addr6" "$pref64" "$nat66_address"
            fi
            printf 'pass in quick on %s inet from any to any keep state label "%s"\n' "$dev" "$label"
            printf 'pass out quick on %s inet from any to any keep state label "%s"\n' "$dev" "$label"
            if [ "$address_mode" = nat66 ]; then
                printf 'pass out on %s inet6 from { %s, %s, %s } to %s keep state label "%s"\n' "$uplink6" "$clat6" "$addr6" "$nat66_address" "$pref64" "$label"
            else
                printf 'pass out on %s inet6 from %s to %s keep state label "%s"\n' "$uplink6" "$clat6" "$pref64" "$label"
            fi
        fi
    } > "$lock/rules.pf"
    pfctl -a "tayga_sfx/$dev" -f "$lock/rules.pf" || fail "Failed to load pf rules for anchor tayga_sfx/$dev"
    record_undo bsd_pf_kill_label "$dev"
    record_undo bsd_pf_flush_state "$dev"
    record_undo bsd_pf_flush_anchor "$dev"
    rm -f "$lock/rules.pf"
}
case "$mode" in
    nat64|siit)
        if [ "$mode" = siit ]; then
            pool=$(awk '$1=="map" {print $2}' "$config")
            map6=$(awk '$1=="map" {print $3}' "$config")
            for token in "$pool" "$map6"; do
                case "$token" in ''|*[!0-9a-fA-F:./]*) fail 'SIIT requires exactly one inline map' ;; esac
            done
        else [ -n "$pool" ] || fail 'NAT64 requires dynamic-pool'
        fi
        addr4=$(get ipv4-addr)
        case "$addr4" in ''|*[!0-9.]*) fail 'Invalid IPv4 address' ;; esac
        if [ "$os" = FreeBSD ]; then
            ifconfig "$dev" inet "$addr4" "$addr4" up
            add_route -4 "$pool" -interface "$dev"
            add_route -6 "$pref64" -interface "$dev"
            wan=$(route -n get default 2>/dev/null | awk '$1=="interface:" {print $2}')
            case "$wan" in ''|*[!a-zA-Z0-9_.:-]*) fail 'An IPv4 default-route interface is required' ;; esac
            fw_pf
        else
            ip -4 addr add "$addr4/32" dev "$dev"
            add_route -4 "$pool" dev "$dev"
            add_route -6 "$pref64" dev "$dev"
            if [ "$mode" = siit ]; then
                native=$(ip -6 route get "${map6%/*}")
                case "$native" in
                    *"dev $dev "*|*"dev $dev") fail 'SIIT IPv6 endpoint routes back into the translator' ;;
                    *'dev '*) ;;
                    *) fail 'SIIT requires a native route to the IPv6 endpoint' ;;
                esac
            fi
            wan=$(ip -4 route show default | awk '{for(i=1;i<NF;i++)if($i=="dev"){print $(i+1);exit}}')
            case "$wan" in ''|*[!a-zA-Z0-9_.:-]*) fail 'An IPv4 default-route interface is required' ;; esac
            if [ "$firewall" = iptables ]; then
                fw_chain iptables filter FORWARD
                iptables -w -t filter -A "$chain" -i "$dev" -o "$wan" -s "$pool" -j ACCEPT
                if [ "$mode" = siit ]; then
                    iptables -w -t filter -A "$chain" -i "$wan" -o "$dev" -d "$pool" -j ACCEPT
                else
                    iptables -w -t filter -A "$chain" -i "$wan" -o "$dev" -d "$pool" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                    fw_chain iptables nat POSTROUTING
                    iptables -w -t nat -A "$chain" -s "$pool" -o "$wan" -j MASQUERADE
                fi
                fw_accept6 "$pref64"
            elif [ "$firewall" = firewalld ]; then
                fw_firewalld
            else fw_nft
            fi
        fi
        ;;
    clat)
        if [ "$os" = FreeBSD ]; then
            default=$(route -n get default 2>/dev/null)
            gateway=$(printf '%s\n' "$default" | awk '$1=="gateway:" {print $2}')
            uplink=$(printf '%s\n' "$default" | awk '$1=="interface:" {print $2}')
        else
            default=$(ip -4 route show default | head -n 1)
            gateway=$(printf '%s\n' "$default" | awk '{for(i=1;i<NF;i++)if($i=="via")print $(i+1)}')
            uplink=$(printf '%s\n' "$default" | awk '{for(i=1;i<NF;i++)if($i=="dev")print $(i+1)}')
        fi
        case "$gateway" in ''|*[!0-9.]*) fail 'CLAT requires an IPv4 gateway for access-route protection' ;; esac
        case "$uplink" in ''|*[!a-zA-Z0-9_.:-]*) fail 'Invalid uplink interface' ;; esac
        peer=${SSH_CONNECTION:-}
        peer=${peer%% *}
        case "$peer" in '') ;; *:*) peer= ;; *[!0-9.]*) fail 'Invalid SSH peer' ;; *) peer=$peer/32 ;; esac
        saved_peer=$(awk '$1=="#" && $2=="installer-management4" {print $3}' "$config")
        case "$saved_peer" in '') ;; *[!0-9.]*) fail 'Invalid saved SSH peer' ;; *) saved_peer=$saved_peer/32 ;; esac
        for destination in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.169.254/32 35.235.240.0/20 $peer $saved_peer; do
            case "$destination" in
                "$gateway"|"$gateway"/*) continue ;;
            esac
            if [ "$os" = FreeBSD ]; then
                dest_bare=${destination%/32}
                if ! netstat -rn -f inet | awk '{print $1}' | grep -F -x -e "$destination" -e "$dest_bare" >/dev/null 2>&1; then
                    add_route -4 "$destination" "$gateway"
                fi
            else
                if [ -z "$(ip -4 route show exact "$destination")" ]; then
                    add_route -4 "$destination" via "$gateway" dev "$uplink"
                fi
            fi
        done
        clat6=$(awk '$1=="map" && $2=="192.0.0.1" {print $3}' "$config")
        case "$clat6" in ''|*[!0-9a-fA-F:]*) fail 'Missing CLAT mapping' ;; esac
        if [ "$address_mode" = proxy-ndp ]; then
            if [ "$os" = FreeBSD ]; then
                link_address=$(ifconfig "$uplink6" | awk '$1=="ether" {print $2; exit}')
                case "$link_address" in ''|*[!0-9a-fA-F:]*) fail 'Missing uplink Ethernet address for proxy NDP' ;; esac
                for address in "$clat6" "$addr6"; do
                    if ndp -n "$address" >/dev/null 2>&1; then fail 'A neighbor entry already exists'; fi
                    if ifconfig "$uplink6" inet6 2>/dev/null | awk '$1=="inet6" {split($2,a,"/");print a[1]}' | grep -Fx "$address" >/dev/null; then
                        fail 'Proxy address is already assigned to the uplink'
                    fi
                    if [ "$address" = "$addr6" ]; then
                        ifconfig "$uplink6" inet6 "$address/128" alias
                        record_undo bsd_del_alias6 "$uplink6" "$address"
                    else
                        ndp -s "$address" "$link_address" proxy
                        record_undo bsd_del_ndp "$address"
                    fi
                done
            else
                set_sysctl "net.ipv6.conf.$uplink6.proxy_ndp" 1
                for address in "$clat6" "$addr6"; do
                    if ip -6 neigh show proxy dev "$uplink6" | awk '{print $1}' | grep -Fx "$address" >/dev/null; then fail 'A proxy NDP entry already exists'; fi
                    if ip -6 addr show dev "$uplink6" | awk '$1=="inet6" {split($2,a,"/");print a[1]}' | grep -Fx "$address" >/dev/null; then fail 'Proxy address is already assigned to the uplink'; fi
                    ip -6 neigh add proxy "$address" dev "$uplink6"
                    record_undo linux_del_proxy_ndp "$address" "$uplink6"
                done
            fi
        elif [ "$address_mode" = nat66 ]; then
            for address in "$clat6" "$addr6"; do
                case "$address" in [fF][cCdD][0-9a-fA-F][0-9a-fA-F]:*) ;; *) fail 'NAT66 requires ULA translation addresses' ;; esac
            done
            [ -n "$nat66_address" ] || fail 'Missing NAT66 source address'
            if [ "$os" = FreeBSD ]; then
                ifconfig "$uplink6" inet6 2>/dev/null | awk '$1=="inet6" && !/tentative|duplicated/ {split($2,a,"/");print a[1]}' | grep -Fx "$nat66_address" >/dev/null || fail 'NAT66 source must be assigned to the uplink (use its displayed spelling)'
            else
                ip -6 addr show dev "$uplink6" | awk '$1=="inet6" && !/tentative|dadfailed/ {split($2,a,"/");print a[1]}' | grep -Fx "$nat66_address" >/dev/null || fail 'NAT66 source must be assigned to the uplink (use its displayed spelling)'
                if [ "$firewall" = iptables ]; then
                    fw_chain ip6tables nat POSTROUTING
                    for address in "$clat6" "$addr6"; do
                        ip6tables -w -t nat -A "$chain" -s "$address/128" -d "$pref64" -o "$uplink6" -j SNAT --to-source "$nat66_address"
                    done
                elif [ "$firewall" = firewalld ]; then
                    for address in "$clat6" "$addr6"; do
                        firewall-cmd --direct --add-rule ipv6 nat POSTROUTING 0 -o "$uplink6" -s "$address/128" -d "$pref64" -j SNAT --to-source "$nat66_address"
                        record_undo fwd_rm_direct ipv6 nat POSTROUTING 0 -o "$uplink6" -s "$address/128" -d "$pref64" -j SNAT --to-source "$nat66_address"
                    done
                fi
            fi
        fi
        if [ "$os" = FreeBSD ]; then
            ifconfig "$dev" inet 192.0.0.1 192.0.0.2 up
            fw_pf
            add_route -6 "$clat6/128" -interface "$dev"
            add_route -4 0.0.0.0/1 -interface "$dev"
            add_route -4 128.0.0.0/1 -interface "$dev"
        else
            ip -4 addr add 192.0.0.1/32 dev "$dev"
            if [ "$firewall" = iptables ]; then
                fw_accept6 "$clat6/128"
                # Reuse the mangle chain from FORWARD for locally generated IPv4.
                iptables -w -t mangle -I OUTPUT 1 -j "TAYGA_SFX_$dev"
                record_undo ipt_del_output_mangle "$dev"
            elif [ "$firewall" = firewalld ]; then
                firewall-cmd --direct --add-rule ipv4 mangle OUTPUT 0 -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
                record_undo fwd_rm_direct ipv4 mangle OUTPUT 0 -o "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
                firewall-cmd --direct --add-rule ipv6 filter FORWARD 0 -i "$dev" -o "$uplink6" -s "$clat6" -j ACCEPT
                record_undo fwd_rm_direct ipv6 filter FORWARD 0 -i "$dev" -o "$uplink6" -s "$clat6" -j ACCEPT
                firewall-cmd --direct --add-rule ipv6 filter FORWARD 0 -i "$uplink6" -o "$dev" -d "$clat6" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                record_undo fwd_rm_direct ipv6 filter FORWARD 0 -i "$uplink6" -o "$dev" -d "$clat6" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
            else fw_nft
            fi
            add_route -6 "$clat6/128" dev "$dev"
            add_route -4 0.0.0.0/1 dev "$dev"
            add_route -4 128.0.0.0/1 dev "$dev"
        fi
        ;;
esac
committed=yes
trap 'rmdir "$lock"' 0
