#!/bin/bash
# End-to-end test of the real agent in Linux network namespaces.
#
#   isp1 (11.0.0.1)    ──eth0─┐
#                             router ──eth2── client (192.168.1.50)
#   isp2 (100.64.0.1)  ──eth1─┘        └─ VLAN 30 ── guest (10.30.0.50)
#
# Both ISPs host the same "internet" server 198.51.100.10:80, which answers
# with its ISP name and the source address it sees. The agent runs for real
# inside the router namespace (nft, ip rule, health checks); interface
# addresses are set by this script in place of systemd-networkd. ISP one
# uses a public-looking range because miniupnpd refuses to map ports on a
# reserved address; nothing leaves the namespaces.
#
# Usage: sudo test/netns-e2e.sh [path/to/novad]      (needs root, nft, ip, ping, conntrack, curl, python3; miniupnpd and upnpc for the UPnP checks; dnsmasq and busybox for the DHCP checks)
set -euo pipefail

NOVAD="${1:-./build/novad}"
NOVAD="$(readlink -f "$NOVAD")"
PASS=0 FAIL=0
R="gn-router" I1="gn-isp1" I2="gn-isp2" C="gn-client" G="gn-guest"
AGENT_PID=""
WORK="$(mktemp -d)"

ok()   { echo "  ✓ $*"; PASS=$((PASS + 1)); }
bad()  { echo "  ✗ $*"; FAIL=$((FAIL + 1)); }
nx()   { ip netns exec "$@"; }
check() { local name="$1"; shift; if eval "$1"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
    [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
    pkill -f "gn-e2e-server" 2>/dev/null || true
    pkill -f "gn-e2e-dns" 2>/dev/null || true
    pkill -f "gn-e2e-ssh" 2>/dev/null || true
    pkill -f "novad dns-proxy" 2>/dev/null || true
    pkill -x miniupnpd 2>/dev/null || true
    pkill -f "files.py 192.168.1.50" 2>/dev/null || true
    pkill -f "gn-e2e-dhcp" 2>/dev/null || true
    pkill -f "gn-e2e-echo" 2>/dev/null || true
    pkill -f "gn-e2e-hold" 2>/dev/null || true
    for ns in $R $I1 $I2 $C $G; do ip netns del "$ns" 2>/dev/null || true; done
    # The agent writes its interface units where networkd reads them: on a
    # machine that runs networkd they would apply at its next reload.
    rm -f /run/systemd/network/*-gn-*
    rm -rf "$WORK" /var/lib/gatenova /run/gatenova /run/gatenova-dns
}
trap cleanup EXIT
cleanup 2>/dev/null || true
WORK="$(mktemp -d)"

[ "$(id -u)" = 0 ] || { echo "needs root"; exit 1; }
[ -x "$NOVAD" ] || { echo "novad not found at $NOVAD (run make novad)"; exit 1; }

echo "Setting up namespaces..."
for ns in $R $I1 $I2 $C $G; do ip netns add "$ns"; nx "$ns" ip link set lo up; done
ip link add eth0 netns $R type veth peer name up0 netns $I1
ip link add eth1 netns $R type veth peer name up0 netns $I2
ip link add eth2 netns $R type veth peer name lan0 netns $C
nx $R ip addr add 11.0.0.2/24 dev eth0
nx $R ip addr add 100.64.0.2/24 dev eth1
nx $R ip addr add 192.168.1.1/24 dev eth2
for d in eth0 eth1 eth2; do nx $R ip link set "$d" up; done
# What networkd would install from RouteTable=/Table= in the generated units:
nx $R ip route add default via 11.0.0.1 dev eth0 table 101
nx $R ip route add default via 100.64.0.1 dev eth1 table 102

for spec in "$I1 11.0.0.1/24 isp1" "$I2 100.64.0.1/24 isp2"; do
    set -- $spec
    nx "$1" ip addr add "$2" dev up0
    nx "$1" ip link set up0 up
    nx "$1" ip addr add 198.51.100.10/32 dev lo
done
nx $C ip addr add 192.168.1.50/24 dev lan0
nx $C ip link set lan0 up
nx $C ip route add default via 192.168.1.1
# Guest network: VLAN 30 on the same cable. The client end of the VLAN is
# moved into its own namespace so guest and LAN hosts are separate machines.
if nx $R ip link add link eth2 name vl-guest type vlan id 30 2>/dev/null; then
    nx $C ip link add link lan0 name g30 type vlan id 30
    nx $C ip link set g30 netns $G
else
    # Kernel without 802.1Q: a plain link with the same name stands in, so
    # the firewall sees exactly the interface networkd would create.
    echo "  (no 802.1Q in this kernel; a plain link named vl-guest stands in for VLAN 30)"
    ip link add vl-guest netns $R type veth peer name g30 netns $G
    # A VLAN device takes its port's MAC address: the client is one machine
    # with the same MAC address on both networks.
    nx $G ip link set g30 address "$(nx $C cat /sys/class/net/lan0/address)"
fi
nx $R ip addr add 10.30.0.1/24 dev vl-guest
nx $R ip link set vl-guest up
nx $G ip addr add 10.30.0.50/24 dev g30
nx $G ip link set g30 up
nx $G ip route add default via 10.30.0.1

cat > "$WORK/server.py" <<'EOF'
# gn-e2e-server: answers "<name> <peer-ip>"
import http.server, sys
name = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"{name} {self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer((sys.argv[2], 80), H).serve_forever()
EOF
nx $I1 python3 -I "$WORK/server.py" isp1 198.51.100.10 gn-e2e-server &
nx $I2 python3 -I "$WORK/server.py" isp2 198.51.100.10 gn-e2e-server &
nx $C  python3 -I "$WORK/server.py" client 0.0.0.0 gn-e2e-server &
nx $G  python3 -I "$WORK/server.py" guest 0.0.0.0 gn-e2e-server &
for _ in $(seq 100); do
    n=0
    for ns in $I1 $I2 $C $G; do nx "$ns" ss -ltnH 'sport = :80' | grep -q . && n=$((n + 1)); done
    [ "$n" = 4 ] && break
    sleep 0.1
done

mkdir -p /var/lib/gatenova
# GateNova has met no device yet (a first start would remember the ones
# already there without a word).
echo '[]' > /var/lib/gatenova/known-devices.json
cat > /var/lib/gatenova/config.json <<'EOF'
{
  "schema": 1,
  "system": { "hostname": "e2e", "domain": "lan", "timezone": "UTC", "flow_offload": false },
  "wans": [
    { "id": "wan1", "name": "ISP one", "device": "eth0", "type": "static", "enabled": true,
      "static": { "address": "11.0.0.2/24", "gateway": "11.0.0.1", "dns": [] },
      "ipv6": { "enabled": false }, "priority": 1, "weight": 1, "monitor": ["198.51.100.10"], "qos": { "enabled": false } },
    { "id": "wan2", "name": "ISP two", "device": "eth1", "type": "static", "enabled": true,
      "static": { "address": "100.64.0.2/24", "gateway": "100.64.0.1", "dns": [] },
      "ipv6": { "enabled": false }, "priority": 2, "weight": 1, "monitor": ["198.51.100.10"], "qos": { "enabled": false } }
  ],
  "multiwan": { "mode": "balance", "interval_sec": 1, "fail_count": 2 },
  "lans": [ { "id": "lan", "name": "LAN", "role": "trusted", "devices": ["eth2"], "address": "192.168.1.1/24",
    "dhcp": { "enabled": true, "start": "192.168.1.100", "end": "192.168.1.200", "lease_hours": 12, "static_leases": [],
      "options": [ { "code": 42, "type": "ip", "value": "192.168.1.50" }, { "code": 119, "type": "domains", "value": "lan, e2e.test" },
        { "code": 43, "type": "hex", "value": "01:02:0a" } ] },
    "ipv6": { "enabled": false } },
    { "id": "guest", "name": "Guest", "role": "guest", "devices": [], "vlan": 30, "parent": "eth2", "address": "10.30.0.1/24",
    "dhcp": { "enabled": true, "mode": "relay", "relay": ["192.168.1.50"], "start": "10.30.0.100", "end": "10.30.0.200", "lease_hours": 4, "static_leases": [] },
    "ipv6": { "enabled": false } } ],
  "dns": { "upstream": "auto", "servers": [], "hosts": [] },
  "firewall": { "aliases": [], "rules": [] },
  "port_forwards": [
    { "id": "pf-web", "name": "Web", "enabled": true, "wan": "any", "protocol": "tcp", "external_port": "8080",
      "internal_ip": "192.168.1.50", "internal_port": "80", "source": "any", "reflection": true } ],
  "management": { "https_port": 443, "allow_lans": ["lan"], "confirm_seconds": 60 },
  "upnp": { "enabled": true, "wan": "wan1", "lans": ["lan"] }
}
EOF

mkdir -p "$WORK/bin"
cat > "$WORK/bin/systemctl" <<'EOF'
#!/bin/sh
# The namespace test runs services directly inside the router netns;
# GateNova's systemd units are not installed on the host.
for arg in "$@"; do
    case "$arg" in
        gatenova-*.service)
            state="${0%/*}/$arg.active"
            case "$1" in
                start|restart|reload-or-restart) : > "$state" ;;
                stop) rm -f "$state" ;;
                show)
                    if [ -f "$state" ]; then echo active; else echo inactive; fi
                    ;;
            esac
            exit 0
            ;;
    esac
done
exec /usr/bin/systemctl "$@"
EOF
chmod +x "$WORK/bin/systemctl"
cat > "$WORK/bin/networkctl" <<'EOF'
#!/bin/sh
# The namespace test has no systemd-networkd, and the real networkctl would
# act on the host. Links go down and up here instead, and what networkd
# would put back (each WAN's routing table) is put back.
case "$1" in
    down) ip link set "$2" down ;;
    up)
        ip link set "$2" up
        case "$2" in
            eth0) ip route replace default via 11.0.0.1 dev eth0 table 101 ;;
            eth1) ip route replace default via 100.64.0.1 dev eth1 table 102 ;;
        esac ;;
esac
exit 0
EOF
chmod +x "$WORK/bin/networkctl"

echo "Starting agent..."
ip netns exec $R env PATH="$WORK/bin:$PATH" "$NOVAD" agent --socket /run/gatenova/agent.sock > "$WORK/agent.log" 2>&1 &
AGENT_PID=$!
for _ in $(seq 50); do [ -S /run/gatenova/agent.sock ] && break; sleep 0.1; done
sleep 3 # a few health checks

api() { curl -s --unix-socket /run/gatenova/agent.sock "http://agent$1"; }
fetch() { nx "$1" curl -s -m 2 "$2" 2>/dev/null || true; }
wan_state() { api /v1/status | python3 -c 'import json,sys; print(json.load(sys.stdin)["wans"][int(sys.argv[1])]["state"])' "$1"; }
first_word() { nx "$1" curl -s -m 2 "$2" 2>/dev/null | cut -d" " -f1; }
curl_code() { nx "$1" curl -s -m 2 -o /dev/null "$2"; echo $?; }

echo "Firewall and routing"
check "ruleset loaded" 'nx $R nft list table inet gatenova >/dev/null'
# The agent installs the rules shortly after it starts; a slow machine may
# need a few seconds more than the sleep above.
eventually() { for _ in $(seq 20); do eval "$1" && return 0; sleep 0.5; done; return 1; }
check "policy rules installed" 'eventually "nx \$R ip -4 rule | grep -q \"fwmark 0x2/0xff lookup 102\""'
check "both WANs healthy" '[ "$(wan_state 0)" = up ] && [ "$(wan_state 1)" = up ]'

echo "Outbound NAT and load balancing"
seen=""
for _ in $(seq 24); do seen+="$(fetch $C http://198.51.100.10/)"$'\n'; done
check "LAN reaches the internet" 'grep -q isp <<<"$seen"'
check "source NAT to WAN address" 'grep -Eq "isp1 11.0.0.2|isp2 100.64.0.2" <<<"$seen" && ! grep -q 192.168.1.50 <<<"$seen"'
check "connections use both lines" 'grep -q isp1 <<<"$seen" && grep -q isp2 <<<"$seen"'

echo "Per-device usage"
sleep 11 # one accounting round (every 10 s)
usage_of() { api /v1/devices | python3 -c 'import json,sys; d=[x for x in json.load(sys.stdin) if x["ip"]==sys.argv[1]]; print(d[0]["today"]["rx"] if d else 0)' "$1"; }
check "client's internet traffic counted" '[ "$(usage_of 192.168.1.50)" -gt 0 ]'
state_of() { api /v1/devices | python3 -c 'import json,sys; d=[x for x in json.load(sys.stdin) if x["ip"]==sys.argv[1]]; print(d[0]["state"] if d else "missing")' "$1"; }
check "client listed as active (neighbor table)" '[ "$(state_of 192.168.1.50)" = active ]'

echo "Inbound"
check "port forward via WAN 1" '[ "$(first_word $I1 http://11.0.0.2:8080/)" = client ]'
check "port forward via WAN 2 (reply leaves by WAN 2)" '[ "$(first_word $I2 http://100.64.0.2:8080/)" = client ]'
nx $I1 ip route add 192.168.1.0/24 via 11.0.0.2
check "WAN cannot reach LAN hosts directly" '[ "$(curl_code $I1 http://192.168.1.50/)" = 28 ]'
check "WAN cannot reach the web UI port (dropped)" '[ "$(curl_code $I1 http://11.0.0.2:443/)" = 28 ]'
check "LAN reaches the web UI port (refused: allowed, nothing listening)" '[ "$(curl_code $C http://192.168.1.1:443/)" = 7 ]'
check "NAT loopback from LAN" '[ "$(first_word $C http://11.0.0.2:8080/)" = client ]'
# WAN guard: new connections with an impossible source never reach a
# port forward. ISP 1 sends from a private address that is not on WAN 1's
# own network, and with one of the LAN's addresses (spoofed). WAN 2's
# own network (100.64.0.0/24, shared address space) passes: see above.
nx $I1 ip addr add 10.99.0.1/32 dev up0
nx $I1 ip addr add 192.168.1.77/32 dev up0
check "private source from the internet dropped" '[ "$(nx $I1 curl -s -m 2 -o /dev/null --interface 10.99.0.1 http://11.0.0.2:8080/; echo $?)" = 28 ]'
nx $I1 curl -s -m 2 -o /dev/null --interface 192.168.1.77 http://11.0.0.2:8080/ || true
check "spoofed LAN source from the internet dropped" 'nx $R nft list chain inet gatenova wan_guard | grep "spoofed" | grep -Eq "packets [1-9]"'
check "WAN 2 network kept in the exempt set" 'eventually "grep -q 100\.64\.0\.0/24 <<<\"\$(nx \$R nft list set inet gatenova wan_nets4)\""'
nx $I1 ip addr del 10.99.0.1/32 dev up0
nx $I1 ip addr del 192.168.1.77/32 dev up0

echo "UPnP"
if command -v miniupnpd >/dev/null && command -v upnpc >/dev/null; then
    mkdir -p "$WORK/www" && echo upnp-ok > "$WORK/www/upnp-ok"
    # A file server that skips http.server's reverse DNS lookup on bind
    # (there is no DNS in the namespaces, and the lookup stalls).
    cat > "$WORK/files.py" <<'EOF2'
import functools, http.server, socketserver, sys
class S(http.server.ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "e2e", self.server_address[1]
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[3])
h.log_message = lambda *a: None
S((sys.argv[1], int(sys.argv[2])), h).serve_forever()
EOF2
    nx $C python3 -I "$WORK/files.py" 192.168.1.50 8081 "$WORK/www" >/dev/null 2>&1 &
    nx $R miniupnpd -d -f /run/gatenova/miniupnpd.conf > "$WORK/upnp.log" 2>&1 &
    for _ in $(seq 100); do
        nx $R ss -ltnH 'sport = :5000' | grep -q . && nx $C ss -ltnH 'sport = :8081' | grep -q . && break
        sleep 0.1
    done
    check "table survives firewall reloads" 'nx $R nft list table inet gatenova_upnp >/dev/null'
    nx $C timeout 10 upnpc -u http://192.168.1.1:5000/rootDesc.xml -e e2e -a 192.168.1.50 8081 9100 TCP >/dev/null 2>&1 || true
    check "device opens a port with UPnP" '[ "$(fetch $I1 http://11.0.0.2:9100/upnp-ok)" = upnp-ok ]'
    check "mapping listed by the agent" 'api /v1/upnp | grep -q "\"external_port\":9100"'
    check "mapping shown in Internet Exposure" 'api /v1/exposure | grep -q "UPnP: e2e"'
    check "low ports refused (secure rules)" '! nx $C timeout 10 upnpc -u http://192.168.1.1:5000/rootDesc.xml -a 192.168.1.50 80 9180 TCP 2>&1 | grep -q "is redirected to internal"'
    check "guest network cannot use UPnP" '! nx $G timeout 6 upnpc -u http://10.30.0.1:5000/rootDesc.xml -a 10.30.0.50 8081 9200 TCP 2>&1 | grep -q "is redirected to internal"'
else
    echo "  (miniupnpd or upnpc not installed; skipped)"
fi

echo "Guest network (VLAN 30)"
check "guest reaches the internet" 'grep -q isp <<<"$(fetch $G http://198.51.100.10/)"'
check "guest cannot reach LAN hosts" '[ "$(curl_code $G http://192.168.1.50/)" = 28 ]'
check "LAN cannot reach guest hosts" '[ "$(curl_code $C http://10.30.0.50/)" = 28 ]'
check "guest cannot reach router services (dropped)" '[ "$(curl_code $G http://10.30.0.1:22/)" = 28 ]'
check "guest cannot reach the web UI port" '[ "$(curl_code $G http://10.30.0.1:443/)" = 28 ]'
check "LAN reaches router services (refused: allowed, nothing listening)" '[ "$(curl_code $C http://192.168.1.1:22/)" = 7 ]'

if command -v dnsmasq >/dev/null && busybox udhcpc --help >/dev/null 2>&1; then
    echo "DHCP relay and options"
    # The guest network's DHCP server is a host on the LAN; GateNova relays
    # to it. GateNova's own dnsmasq runs as the agent wrote it (DHCP only:
    # systemd does not run here, and DNS is tested above).
    printf '%s\n' "port=0" "interface=lan0" "bind-interfaces" "dhcp-range=10.30.0.150,10.30.0.160,255.255.255.0,1h" \
        "dhcp-option=3,10.30.0.1" "dhcp-leasefile=$WORK/server.leases" > "$WORK/gn-e2e-dhcp-server.conf"
    sed -e 's/^port=53$/port=0/' -e 's/^dhcp-script=.*//' -e "s#^dhcp-leasefile=.*#dhcp-leasefile=$WORK/router.leases#" \
        /run/gatenova/dnsmasq.conf > "$WORK/gn-e2e-dhcp-router.conf"
    nx $C dnsmasq -C "$WORK/gn-e2e-dhcp-server.conf"
    nx $R dnsmasq -C "$WORK/gn-e2e-dhcp-router.conf"
    printf '%s\n' '#!/bin/sh' \
        '[ "$1" = bound ] && env | grep -E "^(ip|router|ntpsrv|search|opt43)=" | sort > "$OUT"' 'exit 0' > "$WORK/dhcp-env.sh"
    chmod +x "$WORK/dhcp-env.sh"
    lease() { # NS IFACE OUT [udhcpc options]: asks for a lease and writes what came with it; configures nothing
        local ns="$1" ifc="$2" out="$3"; shift 3
        OUT="$out" nx "$ns" busybox udhcpc -i "$ifc" -n -q -t 4 -T 2 -s "$WORK/dhcp-env.sh" "$@" >/dev/null 2>&1 || true
        cat "$out" 2>/dev/null || true
    }
    got="$(lease $G g30 "$WORK/guest.env")"
    check "guest device gets an address from the LAN's server through the relay" 'grep -Eq "^ip=10\.30\.0\.1(5[0-9]|60)$" <<<"$got" && grep -qx "router=10.30.0.1" <<<"$got"'
    check "relay replies pass as answers: no rule opened for them" '! grep -q "sport 67 udp dport 67" <<<"$(nx $R nft list ruleset)"'
    check "status reports the guest network relaying" '[ "$(api /v1/status | python3 -c "import json,sys; print(json.load(sys.stdin)[\"lans\"][1].get(\"dhcp_relay\"))")" = True ]'
    got="$(lease $C lan0 "$WORK/lan.env" -O ntpsrv -O search -O 43)"
    check "LAN device gets an address from GateNova" 'grep -Eq "^ip=192\.168\.1\.(1[0-9][0-9]|200)$" <<<"$got"'
    check "LAN device gets the extra options" 'grep -qx "ntpsrv=192.168.1.50" <<<"$got" && grep -qx "search=lan e2e.test" <<<"$got" && grep -qx "opt43=01020a" <<<"$got"'
    pkill -f "gn-e2e-dhcp" 2>/dev/null || true
else
    echo "  (dnsmasq or busybox missing: DHCP relay and options not tested)"
fi

echo "Encrypted DNS"
# Each ISP hosts a DNS over TLS and HTTPS server at 198.51.100.53 whose
# answer tells which ISP and which protocol carried the question. The
# forwarder runs in the router's namespace like any router traffic.
(cd "$WORK" && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=gn-e2e-ca \
  && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout srv.key -out srv.csr -subj /CN=dns.e2e.test \
  && printf 'subjectAltName=DNS:dns.e2e.test,IP:198.51.100.53\nextendedKeyUsage=serverAuth\n' > ext \
  && openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 1 -extfile ext) >/dev/null 2>&1
cat > "$WORK/dnssrv.py" <<'PY'
# gn-e2e-dns: answers every A question with one address per protocol
import http.server, socket, ssl, struct, sys, threading
dot_ip, doh_ip, d = sys.argv[1], sys.argv[2], sys.argv[3] # argv[4]: gn-e2e-dns, for cleanup
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(d + "/srv.pem", d + "/srv.key")
def answer(q, ip):
    i = 12
    while q[i]: i += q[i] + 1
    r = bytearray(q[:i + 5]); r[2] |= 0x80; r[3] = 0x80
    r[6:12] = b"\x00\x01\x00\x00\x00\x00"
    return bytes(r) + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip)
def recvn(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b
def conn(c):
    try:
        c = ctx.wrap_socket(c, server_side=True)
        while True:
            q = recvn(c, struct.unpack("!H", recvn(c, 2))[0]); r = answer(q, dot_ip)
            c.sendall(struct.pack("!H", len(r)) + r)
    except Exception: pass
    finally: c.close()
def dot():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("198.51.100.53", 853)); s.listen()
    while True: threading.Thread(target=conn, args=(s.accept()[0],), daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        r = answer(self.rfile.read(int(self.headers["Content-Length"])), doh_ip)
        self.send_response(200); self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
threading.Thread(target=dot, daemon=True).start()
srv = http.server.ThreadingHTTPServer(("198.51.100.53", 443), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
cat > "$WORK/ask.py" <<'PY'
# ask PORT NAME: prints the first A record, or rcode N
import random, socket, struct, sys
q = struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(l)]) + l.encode() for l in sys.argv[2].split(".")) + b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(9)
s.sendto(q, ("127.0.0.1", int(sys.argv[1])))
try: r = s.recv(4096)
except OSError: print("timeout"); sys.exit()
print(f"rcode {r[3] & 15}" if r[3] & 15 else socket.inet_ntoa(r[-4:]))
PY
for spec in "$I1 203.0.113.1 203.0.113.11" "$I2 203.0.113.2 203.0.113.12"; do
    set -- $spec
    nx "$1" ip addr add 198.51.100.53/32 dev lo
    nx "$1" python3 -I "$WORK/dnssrv.py" "$2" "$3" "$WORK" gn-e2e-dns &
done
proxy_conf() { # file listen-port proto port path
    printf '{"listen":"127.0.0.1:%s","servers":[{"proto":"%s","host":"dns.e2e.test","addr":"198.51.100.53","port":%s,"path":"%s"}]}\n' "$2" "$3" "$4" "$5" > "$WORK/$1"
}
proxy_conf dot.json 5053 dot 853 ""
proxy_conf doh.json 5054 doh 443 /dns-query
proxy_conf dead.json 5055 dot 8853 ""
for f in dot doh dead; do
    nx $R env SSL_CERT_FILE="$WORK/ca.pem" "$NOVAD" dns-proxy -c "$WORK/$f.json" > "$WORK/proxy-$f.log" 2>&1 &
done
sleep 1
ask() { nx $R python3 -I "$WORK/ask.py" "$@"; }
check "DNS over TLS answers through WAN 1" '[ "$(ask 5053 who.e2e.test)" = 203.0.113.1 ]'
check "DNS over HTTPS answers through WAN 1" '[ "$(ask 5054 who.e2e.test)" = 203.0.113.11 ]'
check "no encrypted server, no fallback: SERVFAIL" '[ "$(ask 5055 who.e2e.test)" = "rcode 2" ]'
check "20 questions at once, all answered" '[ "$(for i in $(seq 20); do ask 5053 n$i.e2e.test & done; wait)" = "$(yes 203.0.113.1 | head -20)" ]'

echo "Failover"
nx $I1 ip link set up0 down
sleep 4
check "agent marks WAN 1 down" '[ "$(wan_state 0)" = down ]'
seen=""
for _ in $(seq 10); do seen+="$(fetch $C http://198.51.100.10/)"$'\n'; done
check "all new connections use WAN 2" '[ "$(grep -c isp2 <<<"$seen")" -eq 10 ]'
dot2="$(ask 5053 who.e2e.test)" doh2="$(ask 5054 who.e2e.test)"
check "encrypted DNS follows the router's traffic to WAN 2" '[ "$dot2" = 203.0.113.2 ] && [ "$doh2" = 203.0.113.12 ]'
if [ "$dot2" != 203.0.113.2 ] || [ "$doh2" != 203.0.113.12 ]; then echo "    got: TLS $dot2, HTTPS $doh2"; tail -n 5 "$WORK"/proxy-*.log; fi
check "balance map rewritten" 'grep -q "0x00000000-0x00000063 : 0x00000002" <<<"$(nx $R nft list map inet gatenova wan_pick)"'
nx $I1 ip link set up0 up
sleep 4
check "WAN 1 comes back" '[ "$(wan_state 0)" = up ]'

echo "Disconnecting a line by hand"
wanctl() { curl -s --unix-socket /run/gatenova/agent.sock -X POST "http://agent/v1/wans/$1/$2"; }
res="$(wanctl wan1 disconnect)"
check "WAN 1 disconnects at once, without an apply" 'grep -q "\"ok\":true" <<<"$res" && [ "$(wan_state 0)" = down ] && [ "$(api /v1/status | python3 -c "import json,sys; print(json.load(sys.stdin)[\"wans\"][0].get(\"disconnected\"))")" = True ]'
check "its interface is down" '! grep -q "state UP" <<<"$(nx $R ip link show eth0)"'
seen=""
for _ in $(seq 10); do seen+="$(fetch $C http://198.51.100.10/)"$'\n'; done
check "new connections use WAN 2 right away" '[ "$(grep -c isp2 <<<"$seen")" -eq 10 ]'
check "the event log says disconnected, not down" 'python3 -c "import json,sys; t = json.load(sys.stdin)[0][\"text\"]; sys.exit(0 if t.startswith(\"ISP one disconnected\") else 1)" <<<"$(api "/v1/events?limit=1")"'
wanctl wan1 connect > /dev/null
check "connected again, WAN 1 comes back" 'eventually "[ \"\$(wan_state 0)\" = up ]"'
check "a line with a fixed address is not renewed" 'grep -q "nothing to renew" <<<"$(wanctl wan1 reconnect)"'

echo "Apply through the agent"
api /v1/state | python3 -c '
import json,sys
s=json.load(sys.stdin); c=s["candidate"]
c["port_forwards"][0]["external_port"]="9090"
json.dump(c, open(sys.argv[1],"w"))' "$WORK/cand.json"
curl -s --unix-socket /run/gatenova/agent.sock -X PUT --data-binary @"$WORK/cand.json" http://agent/v1/candidate > /dev/null
res="$(curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/apply)"
check "port forward change applied without confirmation" 'grep -q "\"reloaded\":\[\"firewall\"" <<<"$res" && ! grep -q confirm <<<"$res"'
check "new port works" '[ "$(first_word $I2 http://100.64.0.2:9090/)" = client ]'
check "old port closed" '[ "$(curl_code $I2 http://100.64.0.2:8080/)" = 28 ]'

echo "SSH management port"
api /v1/state | python3 -c '
import json,sys
s=json.load(sys.stdin); c=s["candidate"]
c["management"]["ssh"]={"enabled":True,"port":2222,"keys_only":False}
json.dump(c, open(sys.argv[1],"w"))' "$WORK/cand-ssh.json"
curl -s --unix-socket /run/gatenova/agent.sock -X PUT --data-binary @"$WORK/cand-ssh.json" http://agent/v1/candidate > /dev/null
res="$(curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/apply)"
grep -q confirm <<<"$res" && curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/confirm > /dev/null
cat > "$WORK/sshbanner.py" <<'PY'
# gn-e2e-ssh: answers with a banner on TCP 2222 so namespace tests verify nftables
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 2222)); s.listen()
while True:
    c, _ = s.accept()
    try: c.sendall(b"SSH-2.0-test\n")
    except OSError: pass
    finally: c.close()
PY
nx $R python3 -I "$WORK/sshbanner.py" gn-e2e-ssh &
for _ in $(seq 50); do nx $R ss -ltnH 'sport = :2222' | grep -q . && break; sleep 0.1; done
check "SSH firewall rule installed" 'nx $R nft list chain inet gatenova input | grep -F "tcp dport 2222 accept comment \"SSH\"" >/dev/null'
check "allowed LAN reaches the SSH port" '[ "$(nx $C python3 -c '\''import socket; s=socket.create_connection(("192.168.1.1",2222),2); print(s.recv(32).decode().strip())'\'' 2>/dev/null)" = "SSH-2.0-test" ]'
check "guest network cannot reach the SSH port" '[ "$(curl_code $G http://10.30.0.1:2222/)" = 28 ]'
check "WAN cannot reach the SSH port" '[ "$(curl_code $I1 http://11.0.0.2:2222/)" = 28 ]'
api /v1/state | python3 -c '
import json,sys
s=json.load(sys.stdin); c=s["candidate"]
c["management"]["ssh"]["enabled"]=False
json.dump(c, open(sys.argv[1],"w"))' "$WORK/cand-ssh-off.json"
curl -s --unix-socket /run/gatenova/agent.sock -X PUT --data-binary @"$WORK/cand-ssh-off.json" http://agent/v1/candidate > /dev/null
res="$(curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/apply)"
grep -q confirm <<<"$res" && curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/confirm > /dev/null
check "disabling SSH removes its firewall rule" '! nx $R nft list chain inet gatenova input | grep -F "comment \"SSH\"" >/dev/null'

echo "Pausing a device's internet"
# An echo service at the internet address, behind both lines (balance mode).
cat > "$WORK/echo.py" <<'PY'
# gn-e2e-echo: echoes what it gets on TCP 7
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.10", 7)); s.listen()
def serve(c):
    with c:
        try:
            while (d := c.recv(256)):
                c.sendall(d)
        except OSError:
            pass  # closed by the firewall: what some checks expect
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
nx $I1 python3 -I "$WORK/echo.py" gn-e2e-echo &
nx $I2 python3 -I "$WORK/echo.py" gn-e2e-echo &
for _ in $(seq 50); do nx $I1 ss -ltnH 'sport = :7' | grep -q . && nx $I2 ss -ltnH 'sport = :7' | grep -q . && break; sleep 0.1; done
# The client keeps one connection open and writes to it every second,
# logging whether the echo came back.
cat > "$WORK/hold.py" <<'PY'
# gn-e2e-hold: one connection, a line a second, "ok" or "lost" each time
import socket, sys, time
s = socket.create_connection(("198.51.100.10", 7), 3); s.settimeout(0.8)
log = open(sys.argv[1], "a", buffering=1)
for _ in range(300):
    try:
        s.sendall(b"x\n"); s.recv(16); log.write("ok\n")
    except OSError:
        log.write("lost\n")
    time.sleep(1)
PY
nx $C python3 -I "$WORK/hold.py" "$WORK/hold-pause.log" gn-e2e-hold &
sleep 2
mac="$(nx $C cat /sys/class/net/lan0/address)"
pause() { curl -s --unix-socket /run/gatenova/agent.sock -X POST --data-binary "{\"mac\":\"$mac\"$1}" http://agent/v1/devices/pause; }
resume() { curl -s --unix-socket /run/gatenova/agent.sock -X POST --data-binary "{\"mac\":\"$mac\"}" http://agent/v1/devices/resume; }
check "before the pause the open connection works" '[ "$(tail -n 1 "$WORK/hold-pause.log")" = ok ]'
res="$(pause "")"
check "the pause takes effect at once, without an apply" 'grep -q "\"paused\":true" <<<"$res" && grep -q "$mac" <<<"$(nx $R nft list set inet gatenova paused_macs)"'
# A silent line takes the client about two seconds: wait for two.
check "the device's open internet connection is closed" 'sleep 5; [ "$(tail -n 2 "$WORK/hold-pause.log" | sort -u)" = lost ]'
check "a new internet connection is blocked" '[ "$(curl_code $C http://198.51.100.10/)" = 28 ]'
check "the device still reaches GateNova's services" '[ "$(curl_code $C http://192.168.1.1:22/)" = 7 ]'
# The client's MAC is on the guest network too (its VLAN): one entry each.
check "the device list shows the pause" '[ "$(api /v1/devices | python3 -c "import json,sys; print([d.get(\"paused\") for d in json.load(sys.stdin) if d[\"mac\"] == sys.argv[1] and d[\"lan\"] == \"lan\"])" "$mac")" = "[True]" ]'
resume > /dev/null
check "resumed, the internet works again" 'grep -q isp <<<"$(fetch $C http://198.51.100.10/)"'
pause ',"minutes":30' > /dev/null
check "a timed pause goes to the kernel with its time" 'grep -q "$mac timeout 30m" <<<"$(nx $R nft list set inet gatenova paused_macs)"'
resume > /dev/null
check "the event log tells who paused and resumed" 'grep -q "Internet paused for" <<<"$(api "/v1/events?limit=50")" && grep -q "Internet resumed for" <<<"$(api "/v1/events?limit=50")"'
pkill -f "gn-e2e-hold" 2>/dev/null || true

echo "Scheduled rules"
nx $C python3 -I "$WORK/hold.py" "$WORK/hold.log" gn-e2e-hold &
sleep 2
# A block rule for that service from the next full minute (GateNova's time
# zone is UTC here) for ten minutes.
read -r start end start_at < <(python3 -c 'import time; t = time.time(); s = (int(t // 60) + (2 if t % 60 > 45 else 1)) * 60; f = lambda x: time.strftime("%H:%M", time.gmtime(x)); print(f(s), f(s + 600), s)')
api /v1/state | python3 -c '
import json,sys
c=json.load(sys.stdin)["candidate"]
c["firewall"]["rules"].insert(0, {"id": "e2e-sched", "interface": "lan", "enabled": True, "action": "block", "family": "any", "protocol": "tcp",
    "source": "192.168.1.50", "destination": "198.51.100.10", "dest_port": "7", "log": False, "description": "Echo off",
    "schedule": {"start": sys.argv[2], "end": sys.argv[3]}})
json.dump(c, open(sys.argv[1],"w"))' "$WORK/cand-sched.json" "$start" "$end"
curl -s --unix-socket /run/gatenova/agent.sock -X PUT --data-binary @"$WORK/cand-sched.json" http://agent/v1/candidate > /dev/null
res="$(curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/apply)"
grep -q confirm <<<"$res" && curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/confirm > /dev/null
# (Listings are read whole before grep: grep -q stopping early would break the pipe.)
check "scheduled rule loaded behind its switch" 'grep -q "iifname @sched_0" <<<"$(nx $R nft list chain inet gatenova rules_lan)"'
check "before its time the rule is off" '! grep -q elements <<<"$(nx $R nft list set inet gatenova sched_0)"'
check "before its time the open connection works" 'sleep 2; [ "$(tail -n 1 "$WORK/hold.log")" = ok ]'
echo "  (waiting for $start UTC)"
sleep $(( start_at - $(date +%s) + 4 ))
check "at its time the rule switches on" 'grep -q "\"eth2\"" <<<"$(nx $R nft list set inet gatenova sched_0)"'
check "the open connection it now blocks is closed" 'sleep 3; [ "$(tail -n 3 "$WORK/hold.log" | sort -u)" = lost ]'
check "a new connection to it is blocked" '! nx $C python3 -c "import socket; socket.create_connection((\"198.51.100.10\", 7), 2)" 2>/dev/null'
check "the device's other traffic still flows" 'grep -q isp <<<"$(fetch $C http://198.51.100.10/)"'
check "the event log tells the rule started and closed the connection" 'api "/v1/events?limit=50" | grep -q "Echo off started on schedule; closed"'
pkill -f "gn-e2e-hold" 2>/dev/null || true

echo "Policy route without a fallback (kill switch)"
put() { # python that changes c: apply it, and confirm when asked
    api /v1/state | python3 -c "import json,sys; c=json.load(sys.stdin)['running']
$1
json.dump(c, open(sys.argv[1],'w'))" "$WORK/cand-put.json"
    curl -s --unix-socket /run/gatenova/agent.sock -X PUT --data-binary @"$WORK/cand-put.json" http://agent/v1/candidate | grep '"error"' || true
    res="$(curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/apply)"
    grep '"error"' <<<"$res" || true
    if grep -q confirm <<<"$res"; then curl -s --unix-socket /run/gatenova/agent.sock -X POST http://agent/v1/confirm > /dev/null; fi
}
# The one GateNova does not use by itself: traffic it lets go goes to one.
put 'c["firewall"]["rules"] = []; c["policy_routes"] = [{"id": "e2e-kill", "name": "Only line two", "enabled": True, "source": "192.168.1.50",
    "destination": "any", "protocol": "any", "dest_port": "", "wan": "wan2", "fallback": "drop"}]'
sleep 1
check "the device uses its line" '[ "$(first_word $C http://198.51.100.10/)" = isp2 ]'
# The route goes, and with an open connection too: its packets used to find
# the other line, and so did new ones until a health check noticed.
nx $I1 nft 'table ip e2e { counter stray {}; chain in { type filter hook prerouting priority raw; iifname "up0" ip daddr 198.51.100.10 tcp dport { 7, 80 } counter name stray; }; }'
nx $C python3 -I "$WORK/hold.py" "$WORK/hold-kill.log" gn-e2e-hold &
sleep 2
check "its open connection works" '[ "$(tail -n 1 "$WORK/hold-kill.log")" = ok ]'
nx $R ip route del default table 102
check "without the line's route nothing is sent to the other line" '[ -z "$(fetch $C http://198.51.100.10/)" ] && sleep 5 && nx $I1 nft list counter ip e2e stray | grep -q "packets 0 "'
pkill -f "gn-e2e-hold" 2>/dev/null || true
nx $R ip route replace default via 100.64.0.1 dev eth1 table 102
eventually '[ "$(first_word $C http://198.51.100.10/)" = isp2 ]' || true
put 'c["wans"][1]["enabled"] = False'
check "with its line switched off it is still not sent to the other line" '[ "$(wan_state 1)" = disabled ] && [ -z "$(fetch $C http://198.51.100.10/)" ]'
put 'c["wans"][1]["enabled"] = True; c["policy_routes"] = []'
nx $R ip route replace default via 100.64.0.1 dev eth1 table 102
check "without the policy route it is" 'eventually "[ -n \"\$(fetch \$C http://198.51.100.10/)\" ]"'

echo "New devices"
cmac="$(nx $C cat /sys/class/net/lan0/address)"
# Its MAC is on the guest network too (its VLAN): it is one device, announced
# once, on whichever network GateNova saw it first.
check "the LAN client was announced as a new device, once" '[ "$(api "/v1/events?limit=200" | python3 -c "import json,sys; print(sum(1 for e in json.load(sys.stdin) if e[\"text\"].startswith(\"New device on \") and sys.argv[1] in e[\"text\"]))" "$cmac")" = 1 ]'
check "the device list knows when it was first seen" '[ "$(api /v1/devices | python3 -c "import json,sys; print([bool(d.get(\"first_seen\")) for d in json.load(sys.stdin) if d[\"mac\"] == sys.argv[1] and d[\"lan\"] == \"lan\"])" "$cmac")" = "[True]" ]'

echo ""
echo "$PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
    echo "--- WAN networks set, router addresses ---"
    nx $R nft list set inet gatenova wan_nets4 2>&1 || true
    nx $R ip -4 -o addr show 2>&1 || true
    echo "--- agent log ---"; tail -n 30 "$WORK/agent.log"
    exit 1
fi
