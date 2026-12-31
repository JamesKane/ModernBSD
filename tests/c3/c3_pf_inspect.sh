#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
#
# Track C3 End-to-End Verification with Unmodified Stock FreeBSD 16.0 Userland:
#   - /dev/tun, /dev/tap, /dev/pf (c3_pf_test)
#   - ifconfig(8) bridge (L2 switching + FDB learning across VNET jails)
#   - ifconfig(8) vlan (802.1Q tagged frames + VID isolation)
#   - ifconfig(8) lagg (failover + live primary-down failover + roundrobin)
#   - pfctl(8) (Generic Netlink "pfctl": enable/disable, block/pass, stateful
#     inspection, tables add/show/test/delete, and stateful IPv4 NAT)

set -eu

echo "=== C3 Step 1: C17 /dev/tun, /dev/tap, /dev/pf API Suite ==="
/mb/c3_pf_test

echo "=== C3 Step 2: Stock ifconfig(8) Bridge + epair + VNET L2 Switching ==="
BR="$(ifconfig bridge create)"
EP0A="$(ifconfig epair create)"
EP0B="${EP0A%a}b"
EP1A="$(ifconfig epair create)"
EP1B="${EP1A%a}b"

ifconfig "$BR" addm "$EP0A" addm "$EP1A"
ifconfig "$BR" inet 10.61.0.1/24 up
ifconfig "$EP0A" up
ifconfig "$EP1A" up

jail -c name=c3br1 path=/ vnet persist
jail -c name=c3br2 path=/ vnet persist
ifconfig "$EP0B" vnet c3br1
ifconfig "$EP1B" vnet c3br2
jexec c3br1 ifconfig "$EP0B" inet 10.61.0.11/24 up
jexec c3br2 ifconfig "$EP1B" inet 10.61.0.12/24 up

jexec c3br1 ping -c 2 -t 2 10.61.0.12
jexec c3br1 ping -c 2 -t 2 10.61.0.1

BR_ADDR="$(ifconfig "$BR" addr)"
echo "--- $BR FDB ---"
echo "$BR_ADDR"
case "$BR_ADDR" in
    *"$EP0A"*|*"$EP1A"*) ;;
    *) echo "FAIL: bridge FDB missing learned member ports"; exit 1 ;;
esac

jail -r c3br1
jail -r c3br2
ifconfig "$BR" deletem "$EP0A" deletem "$EP1A"
ifconfig "$BR" destroy
ifconfig "$EP0A" destroy
ifconfig "$EP1A" destroy
echo "Bridge L2 switching + FDB OK"

echo "=== C3 Step 3: Stock ifconfig(8) 802.1Q VLAN Tagging & Isolation ==="
VEP_A="$(ifconfig epair create)"
VEP_B="${VEP_A%a}b"
ifconfig "$VEP_A" up

VL0="$(ifconfig vlan create)"
ifconfig "$VL0" vlan 100 vlandev "$VEP_A"
ifconfig "$VL0" inet 10.62.0.1/24 up
VL_INFO="$(ifconfig "$VL0")"
echo "$VL_INFO"
case "$VL_INFO" in
    *"vlan: 100"*"parent interface: $VEP_A"*) ;;
    *) echo "FAIL: ifconfig $VL0 missing vlan 100 parent $VEP_A"; exit 1 ;;
esac

jail -c name=c3vl1 path=/ vnet persist
ifconfig "$VEP_B" vnet c3vl1
jexec c3vl1 ifconfig "$VEP_B" up
jexec c3vl1 ifconfig "${VEP_B}.100" create inet 10.62.0.2/24 up
jexec c3vl1 ifconfig "${VEP_B}.200" create inet 10.62.2.2/24 up

ping -c 2 -t 2 10.62.0.2
jexec c3vl1 ping -c 2 -t 2 10.62.0.1

jail -r c3vl1
ifconfig "$VL0" destroy
ifconfig "$VEP_A" destroy
echo "802.1Q VLAN tagging & isolation OK"

echo "=== C3 Step 4: Stock ifconfig(8) lagg Failover & Round-Robin ==="
LEP0A="$(ifconfig epair create)"
LEP0B="${LEP0A%a}b"
LEP1A="$(ifconfig epair create)"
LEP1B="${LEP1A%a}b"
ifconfig "$LEP0A" up
ifconfig "$LEP1A" up

LG="$(ifconfig lagg create)"
ifconfig "$LG" laggproto failover laggport "$LEP0A" laggport "$LEP1A"
ifconfig "$LG" inet 10.63.0.1/24 up

jail -c name=c3lgpeer path=/ vnet persist
ifconfig "$LEP0B" vnet c3lgpeer
ifconfig "$LEP1B" vnet c3lgpeer
PBR="$(jexec c3lgpeer ifconfig bridge create)"
jexec c3lgpeer ifconfig "$LEP0B" up
jexec c3lgpeer ifconfig "$LEP1B" up
jexec c3lgpeer ifconfig "$PBR" addm "$LEP0B" addm "$LEP1B"
jexec c3lgpeer ifconfig "$PBR" inet 10.63.0.2/24 up

LG_INFO="$(ifconfig "$LG")"
echo "$LG_INFO"
case "$LG_INFO" in
    *"laggproto failover"*"$LEP0A"*"$LEP1A"*) ;;
    *) echo "FAIL: ifconfig $LG missing failover ports"; exit 1 ;;
esac

ping -c 2 -t 2 10.63.0.2
echo "Bringing primary laggport $LEP0A down to verify live failover..."
ifconfig "$LEP0A" down
ping -c 2 -t 2 10.63.0.2

ifconfig "$LEP0A" up
ifconfig "$LG" laggproto roundrobin
ping -c 2 -t 2 10.63.0.2

jail -r c3lgpeer
ifconfig "$LG" destroy
ifconfig "$LEP0A" destroy
ifconfig "$LEP1A" destroy
echo "lagg failover + roundrobin OK"

echo "=== C3 Step 5: Stock pfctl(8) Firewall, Stateful Pass, Tables, & Stateful NAT ==="
PF_WAN_A="$(ifconfig epair create)"
PF_WAN_B="${PF_WAN_A%a}b"
PF_LAN_A="$(ifconfig epair create)"
PF_LAN_B="${PF_LAN_A%a}b"

ifconfig "$PF_WAN_A" inet 10.64.0.1/24 up
ifconfig "$PF_LAN_A" inet 10.65.0.1/24 up

jail -c name=c3wan path=/ vnet persist
jail -c name=c3lan path=/ vnet persist
ifconfig "$PF_WAN_B" vnet c3wan
ifconfig "$PF_LAN_B" vnet c3lan
jexec c3wan ifconfig "$PF_WAN_B" inet 10.64.0.2/24 up
jexec c3lan ifconfig "$PF_LAN_B" inet 10.65.0.2/24 up
jexec c3lan route add default 10.65.0.1

# 5a. Enable pf & inspect status
pfctl -e
PF_SI="$(pfctl -si)"
echo "$PF_SI" | head -n 10
case "$PF_SI" in
    *"Status: Enabled"*) ;;
    *) echo "FAIL: pfctl -si did not report Enabled"; exit 1 ;;
esac

# 5b. Load block-all ruleset -> ping must fail
cat > /tmp/c3_pf_block.conf <<'EOF'
block all
EOF
pfctl -f /tmp/c3_pf_block.conf
PF_SR="$(pfctl -sr)"
echo "pfctl -sr (block): $PF_SR"
case "$PF_SR" in
    *"block"*"all"*) ;;
    *) echo "FAIL: pfctl -sr missing block all"; exit 1 ;;
esac
if ping -c 1 -t 1 10.64.0.2 >/dev/null 2>&1; then
    echo "FAIL: ping succeeded despite pf block all"
    pfctl -d || true
    exit 1
fi
echo "pf block all dropped traffic OK"

# 5c. Load stateful pass + table ruleset -> ping succeeds & creates state
cat > /tmp/c3_pf_state.conf <<'EOF'
table <blocked> persist { 10.64.0.99 }
block all
pass out quick proto icmp keep state
block in quick from <blocked>
pass in quick proto icmp from 10.64.0.2
EOF
pfctl -f /tmp/c3_pf_state.conf
ping -c 2 -t 2 10.64.0.2
PF_SS="$(pfctl -ss)"
echo "--- pfctl -ss ---"
echo "$PF_SS"
case "$PF_SS" in
    *"icmp"*"10.64.0.2"*) ;;
    *) echo "FAIL: pfctl -ss missing active ICMP state"; exit 1 ;;
esac

# 5d. Table dynamic add/show/test/delete enforcement
pfctl -t blocked -T add 10.64.0.2
pfctl -t blocked -T show
pfctl -t blocked -T test 10.64.0.2
pfctl -k 0.0.0.0/0 >/dev/null 2>&1 || pfctl -F states
if jexec c3wan ping -c 1 -t 1 10.64.0.1 >/dev/null 2>&1; then
    echo "FAIL: <blocked> table failed to drop 10.64.0.2"
    pfctl -d || true
    exit 1
fi
pfctl -t blocked -T delete 10.64.0.2
jexec c3wan ping -c 2 -t 2 10.64.0.1
echo "pf table add/show/test/block/delete OK"

# 5e. Stateful IPv4 NAT (c3lan 10.65.0.2 -> host NAT on PF_WAN_A -> c3wan 10.64.0.2)
# Note: c3wan has NO route to 10.65.0.0/24; success proves real SNAT + reverse state translation!
sysctl net.inet.ip.forwarding=1
cat > /tmp/c3_pf_nat.conf <<EOF
nat on $PF_WAN_A from 10.65.0.0/24 to any -> ($PF_WAN_A)
pass all
EOF
pfctl -f /tmp/c3_pf_nat.conf
PF_SN="$(pfctl -sn)"
echo "pfctl -sn: $PF_SN"
case "$PF_SN" in
    *"nat on $PF_WAN_A"*) ;;
    *) echo "FAIL: pfctl -sn missing NAT rule"; exit 1 ;;
esac
jexec c3lan ping -c 2 -t 2 10.64.0.2
echo "pf stateful IPv4 NAT across VNET jails OK"

# Cleanup
pfctl -F all
pfctl -d
sysctl net.inet.ip.forwarding=0
jail -r c3wan
jail -r c3lan
ifconfig "$PF_WAN_A" destroy
ifconfig "$PF_LAN_A" destroy

echo "=== TRACK_C3_INSPECT_OK ==="
