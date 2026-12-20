# ==============================================================================
# RouterOS 7 Removal Script: Complete Clean De-installation of TAYGA
# ==============================================================================
# Strictly removes ONLY objects created and owned by this project (tagged [tayga-unified]).
# Will NEVER delete foreign interfaces, unowned bridges, or untagged NAT/route rules.
#
# Usage:
#   /import file-name=usb1/telekom-xlat/scripts/routeros-remove.rsc
# ==============================================================================

:global TaygaLockOwner
:global TaygaLockToken
:global TaygaLockTime
:global TaygaState
:global TaygaParkedRouteIds

:put "============================================================"
:put " Removing TAYGA Unified Installation..."
:put "============================================================"

# 0. Acquire Unified Lock with 20s wait
:local myToken ("remove-" . [:tostr [/system/clock/get time]] . "-" . [:rndnum from=1000 to=9999])
:local waitCount 0
:local acquired false

:while ($acquired = false and $waitCount < 20) do={
    :local curUp [/system/resource/get uptime]
    :local busy false
    :if ([:len $TaygaLockOwner] > 0 and $TaygaLockOwner != "none") do={
        :local age 0s
        :local ageValid false
        :do {
            :set age ($curUp - $TaygaLockTime)
            :set ageValid true
        } on-error={ :set ageValid false }
        :if ($ageValid = true and $age >= 300s) do={
            :local jobRunning false
            :do {
                :if ($TaygaLockOwner = "controller") do={
                    :if ([:len [/system/script/job find where script="tayga-controller"]] > 0) do={
                        :set jobRunning true
                    }
                }
            } on-error={}
            :if ($jobRunning = false) do={
                :put ("--> Overriding stale lock held by " . $TaygaLockOwner . " (age=" . [:tostr $age] . ")...")
            } else={
                :set busy true
            }
        } else={
            :set busy true
        }
    }
    :if ($busy = false) do={
        :set TaygaLockOwner "remove"
        :set TaygaLockToken $myToken
        :set TaygaLockTime $curUp
        :set acquired true
    } else={
        :put ("--> System locked by " . $TaygaLockOwner . "; waiting for lock release (" . $waitCount . "/20s)...")
        :delay 1s
        :set waitCount ($waitCount + 1)
    }
}

:if ($acquired = false) do={
    :put " [FAIL] Lock could not be acquired within 20s timeout. Aborting remove."
    :error "Aborted: lock busy"
}

# Match complete tags, not an operator's similarly named project.
:local owned "^\\[tayga-unified(:[a-z0-9:-]+)?\\]"
:local failure ""
:onerror err in={
    # Verify lock ownership was maintained before making network state changes
    :if ($TaygaLockToken != $myToken or $TaygaLockOwner != "remove") do={
        :put " [FAIL] Lock was lost before remove operations could start."
        :error "Aborted: lock lost"
    }
    # RouterOS keeps static list entries as unresolved IDs when an interface
    # disappears. Never adopt an untagged entry or sweep arbitrary *NN IDs.
    :foreach ifaceId in=[/interface/find where comment~$owned and (type="bridge" or type="veth")] do={
        :local ifaceName [/interface/get $ifaceId name]
        :foreach member in=[/interface/list/member/find where interface=$ifaceName and !dynamic] do={
            :if (!([/interface/list/member/get $member comment] ~ $owned)) do={
                :error ("Review unowned interface list membership for " . $ifaceName . " in " . [/interface/list/member/get $member list])
            }
        }
    }

    # 1. Restore specifically parked direct WAN default routes if any
    :put "--> Restoring parked direct WAN routes..."
    :if ([:len $TaygaParkedRouteIds] > 0) do={
        :foreach pid in=$TaygaParkedRouteIds do={
            :do {
                :if ([:len [/ip/route/find where .id=$pid]] > 0) do={
                    :put ("--> Re-enabling route: " . $pid)
                    /ip/route/enable $pid
                    :if ([/ip/route/get $pid disabled] = false) do={
                        :local c [/ip/route/get $pid comment]
                        :if ($c ~ "\\[tayga-parked:wan-direct\\]") do={
                            :local tagPos [:find $c " [tayga-parked:wan-direct]"]
                            :if ([:len $tagPos] > 0) do={
                                /ip/route/set $pid comment=[:pick $c 0 $tagPos]
                            } else={
                                :set tagPos [:find $c "[tayga-parked:wan-direct]"]
                                :if ([:len $tagPos] > 0) do={
                                    /ip/route/set $pid comment=[:pick $c 0 $tagPos]
                                }
                            }
                        }
                    }
                }
            } on-error={}
        }
        :set TaygaParkedRouteIds [:toarray ""]
    }

    # Sweep any persistent tagged routes not captured in tracking
    :local leftoverParked [/ip/route/find where comment~"\\[tayga-parked:wan-direct\\]"]
    :foreach lp in=$leftoverParked do={
        :do {
            /ip/route/enable $lp
            :if ([/ip/route/get $lp disabled] = false) do={
                :local c [/ip/route/get $lp comment]
                :local tagPos [:find $c " [tayga-parked:wan-direct]"]
                :if ([:len $tagPos] > 0) do={
                    /ip/route/set $lp comment=[:pick $c 0 $tagPos]
                } else={
                    :set tagPos [:find $c "[tayga-parked:wan-direct]"]
                    :if ([:len $tagPos] > 0) do={
                        /ip/route/set $lp comment=[:pick $c 0 $tagPos]
                    }
                }
            }
        } on-error={}
    }

    # Also restore any legacy tagged orig-wan-default routes
    :local origRoutes [/ip/route/find where comment~"^\\[tayga-unified:orig-wan-default\\]"]
    :foreach r in=$origRoutes do={
        /ip/route/set $r disabled=no comment="[orig-wan-default]"
    }

    # 2. Remove Scheduler & Routes owned by this project
    :put "--> Removing TAYGA scheduler and routes..."
    /system/scheduler/remove [find where comment~$owned]

    # Remove project routes in main table (including legacy /32 probe route)
    /ip/route/remove [find where comment~$owned]
    /ipv6/route/remove [find where comment~$owned]
    /routing/rule/remove [find where comment~$owned]

    # Remove routes in project tables and safe table removal
    :local wanTable [/routing/table/find where name="wan-direct"]
    :if ([:len $wanTable] > 0) do={
        :local tComm [/routing/table/get ($wanTable->0) comment]
        /ip/route/remove [find where routing-table="wan-direct" and comment~$owned]
        :local remainingRoutes [/ip/route/find where routing-table="wan-direct"]
        :if ([:len $remainingRoutes] = 0 and ($tComm ~ $owned)) do={
            /routing/table/remove ($wanTable->0)
        } else={
            :put "--> Table 'wan-direct' contains foreign routes or was not created by this project (retaining table)."
        }
    }

    :local clatTable [/routing/table/find where name="tayga-probe-clat"]
    :if ([:len $clatTable] > 0) do={
        :local cComm [/routing/table/get ($clatTable->0) comment]
        /ip/route/remove [find where routing-table="tayga-probe-clat" and comment~$owned]
        :local remainingClatRoutes [/ip/route/find where routing-table="tayga-probe-clat"]
        :if ([:len $remainingClatRoutes] = 0 and ($cComm ~ $owned)) do={
            /routing/table/remove ($clatTable->0)
        } else={
            :put "--> Table 'tayga-probe-clat' contains foreign routes or was not created by this project (retaining table)."
        }
    }

    :local nat64Table [/routing/table/find where name="tayga-probe-nat64"]
    :if ([:len $nat64Table] > 0) do={
        :local nComm [/routing/table/get ($nat64Table->0) comment]
        /ipv6/route/remove [find where routing-table="tayga-probe-nat64" and comment~$owned]
        :local remainingNat64Routes [/ipv6/route/find where routing-table="tayga-probe-nat64"]
        :if ([:len $remainingNat64Routes] = 0 and ($nComm ~ $owned)) do={
            /routing/table/remove ($nat64Table->0)
        } else={
            :put "--> Table 'tayga-probe-nat64' contains foreign routes or was not created by this project (retaining table)."
        }
    }

    # 3. Remove Firewall NAT & Filter Rules owned by this project
    :put "--> Removing TAYGA firewall rules..."
    /ip/firewall/nat/remove [find where comment~$owned]
    /ipv6/firewall/nat/remove [find where comment~$owned]
    /ipv6/firewall/filter/remove [find where comment~$owned]

    # 4. Stop and Remove Containers owned by this project
    :put "--> Stopping and removing TAYGA containers..."
    :local conts [/container/find where comment~$owned]
    :foreach c in=$conts do={
        :put "--> Stopping container..."
        /container/stop $c
        :local waits 0
        :while (([/container/get $c stopped] != true) && ($waits < 30)) do={
            :delay 1s
            :set waits ($waits + 1)
        }
        :if ([/container/get $c stopped] != true) do={
            :error "Aborted: Container did not stop within 30s. Halting removal to prevent broken network state."
        }
        /container/remove $c
    }

    # 5. Remove Container Environment Lists owned by this project
    :put "--> Removing TAYGA container environment lists..."
    /container/envs/remove [find where comment~$owned]
    /container/envs/remove [find where list="tayga-clat-envs"]
    /container/envs/remove [find where list="tayga-nat64-envs"]
    /container/envs/remove [find where list="tayga-policy-envs"]

    # 5b. Remove Static IPv6 Neighbors & Interface List Memberships owned by this project
    :put "--> Removing static IPv6 neighbors and interface list memberships..."
    /ipv6/neighbor/remove [find where comment~$owned]
    /interface/list/member/remove [find where comment~$owned]

    # 6. Remove Bridge Ports and VETH Interfaces owned by this project
    :put "--> Removing bridge ports and VETH interfaces..."
    /interface/bridge/port/remove [find where comment~$owned]
    /interface/veth/remove [find where comment~$owned]

    # 7. Remove IP Addresses on transport bridges owned by this project
    :put "--> Removing IP addresses on transport bridges..."
    /ip/address/remove [find where comment~$owned]
    /ipv6/address/remove [find where comment~$owned]

    # 8. Remove Bridges owned by this project
    :put "--> Removing transport bridges..."
    /interface/bridge/remove [find where comment~$owned]

    # 9. Clear global variables
    :global TaygaDirectFailCount
    :global TaygaDirectPassCount
    :global TaygaClatFailCount
    :global TaygaNat64FailCount
    :global EnableLanNat66
    :set TaygaState
    :set TaygaParkedRouteIds
    :set TaygaDirectFailCount
    :set TaygaDirectPassCount
    :set TaygaClatFailCount
    :set TaygaNat64FailCount
    :set EnableLanNat66

    # Reading an absent option with :global creates an empty environment
    # entry. Only unset those placeholders, never operator-supplied values.
    :global UseRegistry
    :if ([:typeof $UseRegistry] = "nothing") do={ :set UseRegistry }
    :global RemoteImage
    :if ([:typeof $RemoteImage] = "nothing") do={ :set RemoteImage }
    :global RegistryUrl
    :if ([:typeof $RegistryUrl] = "nothing") do={ :set RegistryUrl }
    :global AllowRemoteScriptFetch
    :if ([:typeof $AllowRemoteScriptFetch] = "nothing") do={ :set AllowRemoteScriptFetch }
    :global LanBridge
    :if ([:typeof $LanBridge] = "nothing") do={ :set LanBridge }
    :global LanUlaPrefix
    :if ([:typeof $LanUlaPrefix] = "nothing") do={ :set LanUlaPrefix }
    :global UplinkDns64
    :if ([:typeof $UplinkDns64] = "nothing") do={ :set UplinkDns64 }
    :global POLICY
    :if ([:typeof $POLICY] = "nothing") do={ :set POLICY }
    :global PreferDirectIpv4
    :if ([:typeof $PreferDirectIpv4] = "nothing") do={ :set PreferDirectIpv4 }
    :global AllowLocalNat64
    :if ([:typeof $AllowLocalNat64] = "nothing") do={ :set AllowLocalNat64 }
    :global Ipv6OnlyLanInterfaces
    :if ([:typeof $Ipv6OnlyLanInterfaces] = "nothing") do={ :set Ipv6OnlyLanInterfaces }

    :put "============================================================"
    :put " TAYGA Unified components cleanly removed!"
    :put " Unowned interfaces and user configurations preserved."
    :put "============================================================"
} do={
    :set failure ("TAYGA removal failed: " . $err)
}

# Release Unified Lock strictly by token match
:if ($TaygaLockToken = $myToken) do={
    :set TaygaLockTime
    :set TaygaLockToken
    :set TaygaLockOwner
}
:if ([:len $failure] > 0) do={ :error $failure }
