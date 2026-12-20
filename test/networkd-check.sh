#!/bin/bash
# Applies the interface units GateNova generates with the real
# systemd-networkd, in network namespaces, and checks what networkd builds
# from them and what GateNova's firewall then lets through:
#
#   isp ══up0══ wan0 ─ router ─ lan0 ── client
#    ║  VLAN 10: the internet line, DHCP from the ISP
#    ║  VLAN 600: IPTV, bridged (iptv0) to the set-top box's port
#    ╚═══════════════ router ─ stb0 ── set-top box, DHCP from the ISP
#
# networkd runs with only GateNova's units and settings, without udev (none
# runs in a namespace; its records are written for it) and without D-Bus. On a kernel without 802.1Q (some
# sandboxes) plain links named like the VLAN devices stand in for them:
# networkd then builds everything else.
#
# Usage: sudo test/networkd-check.sh [path/to/novad]   (needs root, systemd-networkd, ip, nft, conntrack, dnsmasq, busybox, python3)
set -euo pipefail

NOVAD="$(readlink -f "${1:-./build/novad}")"
# GateNova's own networkd settings (the agent owns policy routing).
NETWORKD_CONF="$(cd "$(dirname "$0")/.." && pwd)/image/mkosi.extra/usr/lib/systemd/networkd.conf.d"
NETWORKD=""
for p in /lib/systemd/systemd-networkd /usr/lib/systemd/systemd-networkd; do [ -x "$p" ] && NETWORKD="$p" && break; done
R="gn-ndr-$$" ISP="gn-ndisp-$$" STB="gn-ndstb-$$" CL="gn-ndcl-$$"
CREATED=()
PASS=0 FAIL=0
ND_PID="" DHCP_PID=""
WORK="$(mktemp -d)"

ok()   { echo "  ✓ $*"; PASS=$((PASS + 1)); }
bad()  { echo "  ✗ $*"; FAIL=$((FAIL + 1)); }
nx()   { ip netns exec "$@"; }
check() { local name="$1"; shift; if eval "$1"; then ok "$name"; else bad "$name"; fi; }
eventually() { for _ in $(seq 40); do eval "$1" && return 0; sleep 0.5; done; return 1; }
# NS REGEX CMD...: what CMD prints in NS matches. (No pipe into grep -q:
# with pipefail, CMD killed by the early exit would fail the check.)
matches() { local ns="$1" re="$2"; shift 2; grep -Eq -- "$re" <<<"$(nx "$ns" "$@" 2>/dev/null || true)"; }
# NS REGEX CMD...: CMD works in NS and what it prints does not match.
absent() { local ns="$1" re="$2" out; shift 2; out="$(nx "$ns" "$@" 2>/dev/null)" || return 1; ! grep -Eq -- "$re" <<<"$out"; }

cleanup() {
    [ -n "$ND_PID" ] && kill "$ND_PID" 2>/dev/null || true
    [ -n "$DHCP_PID" ] && kill "$DHCP_PID" 2>/dev/null || true
    for ns in "${CREATED[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
    rm -rf "$WORK"
}
trap cleanup EXIT

[ "$(id -u)" = 0 ] || { echo "needs root"; exit 1; }
[ -x "$NOVAD" ] || { echo "novad not found at $NOVAD (run make novad)"; exit 1; }
[ -n "$NETWORKD" ] || { echo "systemd-networkd not installed"; exit 1; }
[ -f "$NETWORKD_CONF/gatenova.conf" ] || { echo "GateNova's networkd settings not found at $NETWORKD_CONF"; exit 1; }
for tool in nft conntrack dnsmasq busybox python3; do command -v "$tool" >/dev/null || { echo "$tool not installed"; exit 1; }; done
"$NETWORKD" --version | head -1

cat > "$WORK/config.json" <<'EOF'
{
  "schema": 1,
  "system": { "hostname": "nd", "domain": "lan", "timezone": "UTC", "flow_offload": false },
  "wans": [
    { "id": "wan1", "name": "Fiber", "device": "wan0", "type": "dhcp", "vlan": 10, "enabled": true,
      "ipv6": { "enabled": false }, "priority": 1, "weight": 1, "monitor": ["203.0.113.1"], "qos": { "enabled": false } } ],
  "multiwan": { "mode": "failover", "interval_sec": 5, "fail_count": 3 },
  "lans": [ { "id": "lan", "name": "LAN", "role": "trusted", "devices": ["lan0"], "address": "192.168.1.1/24",
    "dhcp": { "enabled": false, "start": "192.168.1.100", "end": "192.168.1.200", "lease_hours": 12, "static_leases": [] },
    "ipv6": { "enabled": false } } ],
  "dns": { "upstream": "auto", "servers": [], "hosts": [] },
  "firewall": { "aliases": [], "rules": [] },
  "port_forwards": [],
  "management": { "https_port": 443, "allow_lans": ["lan"], "confirm_seconds": 60 },
  "iptv": { "enabled": true, "wan": "wan1", "vlan": 600, "port": "stb0" }
}
EOF
"$NOVAD" render -c "$WORK/config.json" -o "$WORK/out" >/dev/null
UNITS="$WORK/out/run/systemd/network"
RULESET="$WORK/out/run/gatenova/ruleset.nft"

echo "Setting up namespaces..."
for ns in $R $ISP $STB $CL; do ip netns add "$ns"; CREATED+=("$ns"); nx "$ns" ip link set lo up; done
ip link add wan0 netns $R type veth peer name up0 netns $ISP
ip link add stb0 netns $R type veth peer name eth0 netns $STB
ip link add lan0 netns $R type veth peer name eth0 netns $CL
nx $ISP ip link set up0 up
TAGGED=1
if nx $ISP ip link add link up0 name up0.10 type vlan id 10 2>/dev/null; then
    nx $ISP ip link add link up0 name up0.600 type vlan id 600
    ISP10=up0.10 ISP600=up0.600
else
    TAGGED=0
    echo "  (no 802.1Q in this kernel: plain links named wan0.10 and wan0.600 stand in for the VLANs)"
    ip link add wan0.10 netns $R type veth peer name i10 netns $ISP
    ip link add wan0.600 netns $R type veth peer name i600 netns $ISP
    ISP10=i10 ISP600=i600
    rm "$UNITS/10-gn-wan0.10.netdev" "$UNITS/10-gn-wan0.600.netdev"
    sed -i '/^VLAN=/d' "$UNITS/10-gn-wan0.network"
fi
nx $ISP ip addr add 203.0.113.1/24 dev $ISP10
nx $ISP ip addr add 10.60.0.1/24 dev $ISP600
nx $ISP ip link set $ISP10 up
nx $ISP ip link set $ISP600 up
nx $ISP dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --bind-interfaces \
    --interface=$ISP10 --interface=$ISP600 --dhcp-leasefile="$WORK/isp.leases" \
    --dhcp-range=203.0.113.100,203.0.113.150,1h --dhcp-range=10.60.0.100,10.60.0.150,1h >"$WORK/dnsmasq.log" 2>&1 &
DHCP_PID=$!
nx $CL ip addr add 192.168.1.50/24 dev eth0
nx $CL ip link set eth0 up
nx $STB ip link set eth0 up

# GateNova's settings that bear on what follows (the agent sets them on
# the router): loose reverse-path filtering, and the line's table as the
# way out. GateNova never loads br_netfilter; a host with Docker has it,
# and it would hand bridged frames to the firewall.
nx $R sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2
for k in iptables ip6tables arptables; do
    if [ -e /proc/sys/net/bridge/bridge-nf-call-$k ]; then nx $R sysctl -qw net.bridge.bridge-nf-call-$k=0; fi
done
nx $R ip rule add from all lookup 101 priority 40000

cat > "$WORK/run-networkd.sh" <<'EOF'
#!/bin/bash
# networkd sees only GateNova's units and settings, as on a machine (not in
# a container: /run/systemd says which), with no D-Bus.
set -e
mount -t tmpfs -o mode=0755 tmpfs /run/systemd
for d in /run/systemd/network /run/systemd/networkd.conf.d /run/systemd/netif /etc/systemd/network /run/udev /run/dbus; do
    mkdir -p "$d"
    mount -t tmpfs -o mode=0755 tmpfs "$d"
done
if [ -d /usr/lib/systemd/network ]; then mount -t tmpfs -o mode=0755 tmpfs /usr/lib/systemd/network; fi
cp "$1"/* /run/systemd/network/
cp "$3"/*.conf /run/systemd/networkd.conf.d/
chown systemd-network:systemd-network /run/systemd/netif
# networkd configures a link only once udev has recorded it
# (/run/udev/data/n<index>). No udev runs in the namespace: the records are
# written beforehand for every interface index it will use.
mkdir -p /run/udev/data
for i in $(seq 1 200); do : > "/run/udev/data/n$i"; done
export SYSTEMD_LOG_LEVEL=debug
exec "$2"
EOF
nx $R unshare --mount --propagation private bash "$WORK/run-networkd.sh" "$UNITS" "$NETWORKD" "$NETWORKD_CONF" > "$WORK/networkd.log" 2>&1 &
ND_PID=$!
if ! eventually 'kill -0 $ND_PID 2>/dev/null && matches $R "192\.168\.1\.1/24" ip -4 addr show dev lan0'; then
    echo "  ✗ networkd did not set up the router (no LAN address after 20 s)"
    grep -E '^(wan0|lan0|stb0|iptv0)|udev|[Ff]ail|[Ee]rror' "$WORK/networkd.log" | tail -40 || true
    exit 1
fi

echo "Internet line on VLAN 10"
if [ "$TAGGED" = 1 ]; then
    check "networkd builds the line's VLAN on its port" 'eventually "matches \$R \"vlan protocol 802.1Q id 10\" ip -d link show wan0.10"'
fi
check "the line gets its address from the ISP (DHCP)" 'eventually "matches \$R \"inet 203\.0\.113\.1[0-9]{2}/24\" ip -4 addr show dev wan0.10"'
check "its default route goes into the line's own table" 'eventually "matches \$R \"default via 203\.0\.113\.1 dev wan0\.10\" ip route show table 101"'
check "the line works" 'nx $R ping -c 1 -W 2 -I wan0.10 203.0.113.1 >/dev/null'
check "the port itself has no address" 'absent $R inet ip addr show dev wan0'
check "LAN address on its port" 'eventually "matches \$R \"192\.168\.1\.1/24\" ip -4 addr show dev lan0"'

echo "IPTV on VLAN 600"
if [ "$TAGGED" = 1 ]; then
    check "networkd builds the TV VLAN on the same port" 'eventually "matches \$R \"vlan protocol 802.1Q id 600\" ip -d link show wan0.600"'
fi
check "the TV VLAN and the set-top box's port join the bridge" 'eventually "[ \"\$(nx \$R ip -o link show master iptv0 2>/dev/null | grep -Eo \"(wan0\.600|stb0)@\" | sort | tr -d \"\n\")\" = \"stb0@wan0.600@\" ]"'
check "the bridge has no address" 'absent $R inet ip addr show dev iptv0'
check "the bridge does no IGMP snooping" 'matches $R "mcast_snooping 0" ip -d link show iptv0'
printf '%s\n' '#!/bin/sh' 'case "$1" in bound|renew) ip addr add "$ip/${mask:-24}" dev "$interface";; esac' 'exit 0' > "$WORK/udhcpc.sh"
chmod +x "$WORK/udhcpc.sh"
# A TV stream: 200 multicast packets from the provider on VLAN 600.
stream() {
    nx $ISP python3 -I -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.60.0.1"))
for _ in range(200): s.sendto(b"x" * 1316, ("239.1.1.1", 5000))'
    sleep 0.5
}
ip_in() { nx $R awk '/^Ip: [0-9]/ { print $4 }' /proc/net/snmp; }   # packets GateNova's IP stack received
stb_rx() { nx $STB cat /sys/class/net/eth0/statistics/rx_packets; }
# The bridge hands GateNova a copy of every multicast frame: without the
# firewall's bridge rule, its IP stack would take in the TV streams.
a="$(ip_in)"; stream; b="$(ip_in)"
check "without its firewall, GateNova would take in the TV streams" '[ $((b - a)) -ge 200 ]'
nx $R nft -f "$RULESET"
check "GateNova's firewall loads" 'nx $R nft list table bridge gatenova >/dev/null'
nx $R conntrack -F >/dev/null 2>&1 || true
nx $STB busybox udhcpc -i eth0 -n -q -t 5 -T 2 -s "$WORK/udhcpc.sh" >/dev/null 2>&1 || true
STB_IP="$(nx $STB ip -4 -o addr show dev eth0 | grep -Eo '10\.60\.0\.[0-9]+' || true)"
check "the set-top box gets its address from the provider, through GateNova" 'matches $STB "inet 10\.60\.0\.1[0-9]{2}/24" ip -4 addr show dev eth0'
check "the set-top box reaches the provider's TV network" 'nx $STB ping -c 1 -W 2 10.60.0.1 >/dev/null'
a="$(ip_in)"; s="$(stb_rx)"; stream; b="$(ip_in)"; t="$(stb_rx)"
check "TV streams reach the set-top box" '[ $((t - s)) -ge 200 ]'
check "GateNova's IP stack does not see them" '[ $((t - s)) -ge 200 ] && [ $((b - a)) -lt 20 ]'
check "the bridge rule dropped GateNova's copies" 'matches $R "packets [0-9]{3,}" nft list table bridge gatenova'
check "the TV traffic never reaches GateNova's connection tracking" '[ -n "$STB_IP" ] && absent $R "10\.60\.0\." conntrack -L'
check "the line still works with the firewall loaded" 'nx $R ping -c 1 -W 2 -I wan0.10 203.0.113.1 >/dev/null'

if [ "$FAIL" -gt 0 ]; then
    echo "--- policy rules, the line's table, reverse-path filter"
    nx $R ip -4 rule || true
    nx $R ip -4 route show table 101 || true
    nx $R sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.wan0/10.rp_filter 2>/dev/null || true
    echo "--- the ISP's dnsmasq"
    tail -20 "$WORK/dnsmasq.log" || true
    echo "--- networkd settings it was given"
    cat "$NETWORKD_CONF"/*.conf
    echo "--- networkd log (links, failures; last 60 lines)"
    grep -E '^(wan0|lan0|stb0|iptv0)|udev|[Ff]ail|[Ee]rror|[Ww]arn' "$WORK/networkd.log" | tail -60 || true
fi
echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
