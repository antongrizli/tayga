# Run ONLY on a fresh disposable CHR. See deploy/mikrotik/README.md.
:if (!([/system/resource/get board-name] ~ "^CHR") or [/system/identity/get name] != "tayga-test-chr") do={
    :error "Requires disposable tayga-test-chr"
}
:if ([:len [/interface/bridge/find]] != 0 or [:len [/container/find]] != 0 or [:len [/ipv6/firewall/filter/find where !dynamic]] != 0) do={
    :error "Expected a clean CHR"
}

# Run the actual installers up to container creation, without pulling images.
:local networkStage do={
    :local sourceText [/file/get $1 contents]
    :local boundary [:find $sourceText $2]
    :if ([:typeof $boundary] != "num") do={ :error "Missing installer stage boundary" }
    :local setup [:parse [:pick $sourceText 0 $boundary]]
    $setup
}
/interface/list/add name=LAN
/interface/bridge/add name=bridge
/interface/list/member/add list=LAN interface=bridge
/ipv6/address/add address=fd00:88::1/64 interface=bridge
/ipv6/firewall/nat/add chain=srcnat out-interface=ether1 action=masquerade
/ipv6/firewall/filter/add chain=forward action=fasttrack-connection connection-state=established,related
/ipv6/firewall/filter/add chain=forward action=accept connection-state=established,related,untracked
/ipv6/firewall/filter/add chain=forward action=drop connection-state=invalid
/ipv6/firewall/filter/add chain=forward action=drop src-address=2001:db8::/32 comment="site policy"
/ipv6/firewall/filter/add chain=forward action=drop comment="final deny"
/ip/route/add dst-address=0.0.0.0/0 gateway=1.1.1.1 disabled=yes comment="[tayga-unified-other] owner"
:global EnableLanNat66 true
:global TaygaDirectFailCount 2
:global TaygaNat64FailCount 2
:global PreferDirectIpv4 "yes"
:for n from=1 to=2 do={
    $networkStage "routeros-install-clat.rsc" "# --- 16. Create Container"
    $networkStage "routeros-install-nat64.rsc" "# --- 11. Create Container"
    :if ([:len [/ipv6/firewall/nat/find]] != 1) do={ :error "Duplicated existing WAN masquerade" }
    :foreach kind in={"clat";"nat64"} do={
        :local peer [/interface/veth/get [find where name=("veth-" . $kind)] container-mac-address]
        :if ([:tostr $peer] = "00:00:00:00:00:00" or [:len [/ipv6/neighbor/find where interface=("bridge-" . $kind) and mac-address=$peer and !dynamic]] != 1) do={
            :error "Static neighbor must use the container end of the VETH"
        }
    }
}

:local checksPassed false
:local denied false
:local accepts 0
:foreach rule in=[/ipv6/firewall/filter/find where chain=forward and !dynamic] do={
    :local desc [/ipv6/firewall/filter/get $rule comment]
    :if ($desc = "site policy") do={ :set checksPassed true }
    :if ($desc = "final deny") do={ :set denied true }
    :if ($desc ~ "tayga-unified") do={
        :if (!$checksPassed or $denied) do={ :error ("Misplaced transit rule: " . $desc) }
        :set accepts ($accepts + 1)
    }
}
:if ($accepts != 5) do={ :error "Missing or duplicate forwarding rules" }
:if ([:len [/ipv6/firewall/filter/find where action=fasttrack-connection and !disabled]] != 1) do={
    :error "Changed administrator FastTrack policy"
}

# The operator has disabled the broad rule. A different, restricted rule
# must not mask missing LAN or CLAT masquerade. Also exercise a conditional
# last drop, which must stay ahead of the accepts.
/ipv6/firewall/nat/disable [find where out-interface=ether1]
/ipv6/firewall/nat/add chain=srcnat out-interface=ether1 src-address=fd42::/64 action=masquerade
/ipv6/firewall/filter/remove [find where comment="final deny"]
$networkStage "routeros-install-clat.rsc" "# --- 16. Create Container"
:if ([:len [/ipv6/firewall/nat/find where !disabled and comment~"tayga-unified"]] != 2) do={
    :error "A disabled or restricted masquerade was treated as universal"
}
:set checksPassed false
:foreach rule in=[/ipv6/firewall/filter/find where chain=forward and !dynamic] do={
    :local desc [/ipv6/firewall/filter/get $rule comment]
    :if ($desc = "site policy") do={ :set checksPassed true }
    :if ($desc ~ "tayga-unified" and !$checksPassed) do={ :error "Bypassed conditional drop" }
}

# A foreign list reference must neither be erased nor turn into an orphan ID.
/interface/list/add name=site
/interface/list/member/add list=site interface=bridge-clat
:local refused false
:do { /import file-name=routeros-remove.rsc } on-error={ :set refused true }
:if (!$refused or [:len [/interface/list/member/find where list=site and interface=bridge-clat]] != 1 or [:len [/interface/veth/find]] != 2) do={
    :error "Failed to protect a foreign membership before teardown"
}
/interface/list/member/remove [find where list=site and interface=bridge-clat]
/import file-name=routeros-remove.rsc
/import file-name=routeros-remove.rsc
:if ([:len [/interface/list/member/find]] != 1 or [:len [/interface/list/member/find where list=LAN and interface=bridge]] != 1) do={
    :error "Orphaned or lost LAN membership"
}
:if ([:len [/interface/bridge/find]] != 1 or [:len [/interface/veth/find]] != 0 or [:len [/ipv6/neighbor/find where !dynamic]] != 0) do={
    :error "Transport objects left behind"
}
:if ([:len [/ipv6/firewall/filter/find where !dynamic]] != 4 or [:len [/ipv6/firewall/nat/find]] != 2 or [:len [/ipv6/address/find where interface=bridge and !dynamic]] != 1) do={
    :error "IPv6 policy or address not restored"
}
:if ([:len [/ip/route/find where gateway="1.1.1.1" and disabled]] != 1 or [:len [/routing/table/find where !dynamic]] != 0 or [:len [/routing/rule/find]] != 0) do={
    :error "Routing policy not restored"
}
:if ([:len [/system/script/environment/find where name~"^Tayga"]] != 0 or [:len [/container/envs/find]] != 0) do={
    :error "Controller state left behind"
}
:if ([:len [/system/script/environment/find where name="LanBridge"]] != 0 or $PreferDirectIpv4 != "yes") do={
    :error "Remove unset installer variables and preserve explicit options"
}
:put "PASS: RouterOS install, reinstall, ownership, teardown and repeat removal"
