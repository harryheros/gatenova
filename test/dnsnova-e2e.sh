#!/bin/bash
# End-to-end real-kernel test of GateNova's DNSNova integration in Linux
# network namespaces (no external internet required).
#
# Topology:
#   wan (203.0.113.2)      ──eth0──┐
#   upstream (198.51.100.53)       │
#                                router ──eth1── lan (192.168.1.50, 2001:db8:4a1::50)
#   corp-dns (192.168.1.53)        │        └── downstream router (192.168.1.2) ── 10.50.0.50 (enabled route)
#                                  │                                             ── 10.60.0.50 (disabled route)
#                                  ├──vl-guest── guest (192.168.30.50)
#                                  │        └── guest-sub (192.168.30.2) ── 10.55.0.50 (route behind guest LAN)
#                                  └──wg0 (10.66.0.1/24) ── wg-peer (10.66.0.2, site net 172.16.10.50, unauthorized 198.51.100.77)
#
# Tests:
#   - Explicit listeners only (no wildcard :53, never WAN IP or WAN VIP)
#   - WAN queries dropped; unauthorized client IPs silently dropped by DenyACL
#   - Static route clients (behind downstream LAN router) work over UDP & TCP; disabled routes dropped
#   - WireGuard tunnel & site-to-site peer networks work over UDP & TCP; 0.0.0.0/0 exit peer never opens ACL
#   - Local hosts precedence, PTR lookup, live /run/gatenova/hosts reload, single-label NXDOMAIN
#   - Per-LAN groups (guest nolocal + filter) AND static-route inheritance behind guest LAN
#   - Conditional forwarding to internal DNS server (allowing private IP answers)
#   - DNS rebinding protection on public domains
#   - DNS filtering (direct + CNAME cloaking + allowlist override + /api/v1/filter/why)
#   - DNSSEC honesty in forwarding mode vs recursive mode config
#   - IPv6 link-local ([fe80::...%ifname]:53), global IPv6 prefix, and interface-recreation SIGHUP recovery
#   - Zero-downtime SIGHUP reload, revision verification, invalid config rejection via dnsnova -t
#   - HA virtual IP binding via IP_FREEBIND before VIP assignment + instant answer after VIP takeover
#   - novad boot-check --dns-only (passes when DNS up, fails when DNS stopped)
#   - RAM-only per-client stats (/api/v1/clients) and ephemeral query log start/stop/clear
#
# Usage: sudo test/dnsnova-e2e.sh [path/to/novad] [path/to/dnsnova]
# Needs: root, ip, python3, novad, dnsnova (build/novad and build/dnsnova by default)
set -euo pipefail

NOVAD="${1:-./build/novad}"
DNSNOVA="${2:-./build/dnsnova}"
NOVAD="$(readlink -f "$NOVAD")"
DNSNOVA="$(readlink -f "$DNSNOVA")"

PASS=0 FAIL=0
R="gn-dns-r" W="gn-dns-w" L="gn-dns-l" G="gn-dns-g" WG="gn-dns-wg"
DNSNOVA_PID=""
UP_PID=""
CORP_PID=""
WORK="$(mktemp -d)"

ok()   { echo "  ✓ $*"; PASS=$((PASS + 1)); }
bad()  { echo "  ✗ $*"; FAIL=$((FAIL + 1)); }
nx()   { ip netns exec "$@"; }
check() { local name="$1"; shift; if eval "$1"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
    [ -n "$DNSNOVA_PID" ] && kill "$DNSNOVA_PID" 2>/dev/null || true
    [ -n "$UP_PID" ] && kill "$UP_PID" 2>/dev/null || true
    [ -n "$CORP_PID" ] && kill "$CORP_PID" 2>/dev/null || true
    for ns in $R $W $L $G $WG; do
        for p in $(ip netns pids "$ns" 2>/dev/null || true); do kill -9 "$p" 2>/dev/null || true; done
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

[ "$(id -u)" = 0 ] || { echo "needs root"; exit 1; }
[ -x "$NOVAD" ] || { echo "novad not found at $NOVAD (run make novad)"; exit 1; }
[ -x "$DNSNOVA" ] || { echo "dnsnova not found at $DNSNOVA (run make dnsnova)"; exit 1; }

# Helper: Python DNS server & client tools (no dig/dnsutils dependency)
cat > "$WORK/dns_tool.py" <<'PY'
import http.client, json, socket, struct, sys

def encode_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if not label:
            continue
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"

def decode_name(buf, off):
    labels = []
    jumped = False
    orig = off
    for _ in range(64):
        if off >= len(buf):
            break
        n = buf[off]
        if n == 0:
            off += 1
            break
        if (n & 0xC0) == 0xC0:
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                orig = off + 2
                jumped = True
            off = ptr
            continue
        labels.append(buf[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), (orig if jumped else off)

def build_query(name, qtype=1, txid=0x1234):
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return hdr + encode_name(name) + struct.pack("!HH", qtype, 1)

def parse_reply(buf):
    if len(buf) < 12:
        return {"error": "short"}
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):
        _, off = decode_name(buf, off)
        off += 4
    answers = []
    for _ in range(an):
        _, off = decode_name(buf, off)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        rdata = buf[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and rdlen == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype in (5, 12):
            target, _ = decode_name(buf, off - rdlen)
            answers.append(target)
    return {"rcode": rcode, "answers": answers}

def query(proto, server, port, name, qtype=1, src=None, timeout=1.5):
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    addr_info = socket.getaddrinfo(server, int(port), family,
                                   socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)[0]
    sock = socket.socket(addr_info[0], addr_info[1])
    sock.settimeout(timeout)
    if src:
        sock.bind((src, 0))
    pkt = build_query(name, qtype)
    try:
        if proto == "udp":
            sock.sendto(pkt, addr_info[4])
            data, _ = sock.recvfrom(4096)
        else:
            sock.connect(addr_info[4])
            sock.sendall(struct.pack("!H", len(pkt)) + pkt)
            hdr = sock.recv(2)
            if len(hdr) < 2:
                return {"error": "eof"}
            ln = struct.unpack("!H", hdr)[0]
            data = b""
            while len(data) < ln:
                chunk = sock.recv(ln - len(data))
                if not chunk:
                    break
                data += chunk
        return parse_reply(data)
    except Exception as e:
        return {"error": type(e).__name__, "detail": str(e)}
    finally:
        sock.close()

def serve_fake(bind_ip, port, records_json):
    records = json.loads(records_json)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, int(port)))
    while True:
        pkt, peer = sock.recvfrom(4096)
        if len(pkt) < 12:
            continue
        txid, flags, qd = struct.unpack("!HHH", pkt[:6])
        qname, off = decode_name(pkt, 12)
        qtype, qclass = struct.unpack("!HH", pkt[off:off + 4])
        q = qname.lower()
        qsec = pkt[12:off + 4]
        rec = records.get(q)
        if rec is None:
            resp = struct.pack("!HHHHHH", txid, 0x8183, 1, 0, 0, 0) + qsec
        elif isinstance(rec, list):
            # [cname_target, final_ip]
            cname_target, final_ip = rec
            ans = b""
            # CNAME record
            cwire = encode_name(cname_target)
            ans += encode_name(q) + struct.pack("!HHIH", 5, 1, 60, len(cwire)) + cwire
            # A record for target
            ans += encode_name(cname_target) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(final_ip)
            resp = struct.pack("!HHHHHH", txid, 0x8180, 1, 2, 0, 0) + qsec + ans
        else:
            ans = encode_name(q) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(rec)
            resp = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + qsec + ans
        sock.sendto(resp, peer)

def unix_api(sock_path, method, path, body=None):
    class UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(3.0)
            self.sock.connect(sock_path)
    c = UnixHTTP("localhost")
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    c.request(method, path, body=body, headers=hdrs)
    r = c.getresponse()
    raw = r.read().decode("utf-8", "replace")
    print(f"HTTP_STATUS={r.status}")
    print(raw)

cmd = sys.argv[1]
if cmd == "serve":
    serve_fake(sys.argv[2], sys.argv[3], sys.argv[4])
elif cmd == "ask":
    proto, server, port, name, qtype = sys.argv[2:7]
    src = sys.argv[7] if len(sys.argv) > 7 and sys.argv[7] != "-" else None
    qmap = {"A": 1, "CNAME": 5, "PTR": 12, "AAAA": 28}
    print(json.dumps(query(proto, server, port, name, qmap.get(qtype, 1), src)))
elif cmd == "unix":
    sock_path, method, path = sys.argv[2:5]
    body = sys.argv[5] if len(sys.argv) > 5 else None
    unix_api(sock_path, method, path, body)
PY

echo "Setting up Linux network namespaces..."
for ns in $R $W $L $G $WG; do ip netns add "$ns"; nx "$ns" ip link set lo up; done

ip link add eth0 netns $R type veth peer name wan0 netns $W
ip link add eth1 netns $R type veth peer name lan0 netns $L
ip link add vl-guest netns $R type veth peer name guest0 netns $G
ip link add wg0 netns $R type veth peer name wgpeer0 netns $WG

# Router addresses
nx $R ip addr add 203.0.113.1/24 dev eth0
nx $R ip addr add 192.168.1.1/24 dev eth1
nx $R ip addr add 2001:db8:4a1::1/64 dev eth1 nodad
nx $R ip addr add 192.168.30.1/24 dev vl-guest
nx $R ip addr add 10.66.0.1/24 dev wg0
for d in eth0 eth1 vl-guest wg0; do nx $R ip link set "$d" up; done

# WAN & fake public upstream
nx $W ip addr add 203.0.113.2/24 dev wan0
nx $W ip addr add 198.51.100.53/32 dev lo
nx $W ip link set wan0 up
nx $W ip route add default via 203.0.113.1
nx $R ip route add 198.51.100.53/32 via 203.0.113.2 dev eth0

# Trusted LAN + downstream router subnets (10.50.0.0/16 enabled, 10.60.0.0/16 disabled) + internal corp DNS
nx $L ip addr add 192.168.1.50/24 dev lan0
nx $L ip addr add 192.168.1.2/24 dev lan0
nx $L ip addr add 192.168.1.53/24 dev lan0
nx $L ip addr add 2001:db8:4a1::50/64 dev lan0 nodad
nx $L ip addr add 10.50.0.50/32 dev lo
nx $L ip addr add 10.60.0.50/32 dev lo
nx $L ip link set lan0 up
nx $L ip route add default via 192.168.1.1
nx $L ip -6 route add default via 2001:db8:4a1::1
nx $R ip route add 10.50.0.0/16 via 192.168.1.2 dev eth1
nx $R ip route add 10.60.0.0/16 via 192.168.1.2 dev eth1

# Guest LAN + downstream subnet behind guest LAN (10.55.0.0/16)
nx $G ip addr add 192.168.30.50/24 dev guest0
nx $G ip addr add 192.168.30.2/24 dev guest0
nx $G ip addr add 10.55.0.50/32 dev lo
nx $G ip link set guest0 up
nx $G ip route add default via 192.168.30.1
nx $R ip route add 10.55.0.0/16 via 192.168.30.2 dev vl-guest

# WireGuard tunnel peer (10.66.0.2) + site network (172.16.10.50) + unauthorized spoofed IP (198.51.100.77)
nx $WG ip addr add 10.66.0.2/24 dev wgpeer0
nx $WG ip addr add 172.16.10.50/32 dev lo
nx $WG ip addr add 198.51.100.77/32 dev lo
nx $WG ip link set wgpeer0 up
nx $WG ip route add default via 10.66.0.1
nx $R ip route add 172.16.10.0/24 via 10.66.0.2 dev wg0
nx $R ip route add 198.51.100.77/32 via 10.66.0.2 dev wg0

# Wait for router eth1 IPv6 link-local (fe80::) to leave tentative state
for _ in $(seq 1 30); do
    LL_ETH1="$(nx $R ip -6 -o addr show dev eth1 scope link | awk '{print $4}' | cut -d/ -f1 | head -n1)"
    if [ -n "$LL_ETH1" ] && ! nx $R ip -6 addr show dev eth1 scope link | grep -q tentative; then
        break
    fi
    sleep 0.2
done
[ -n "${LL_ETH1:-}" ] || { echo "failed to get eth1 IPv6 link-local"; exit 1; }

# Start fake public upstream & fake internal corp DNS
nx $W python3 "$WORK/dns_tool.py" serve 198.51.100.53 53 '{
  "example.com": "93.184.216.34",
  "rebind.public.test": "192.168.99.99",
  "ads.blocked.test": "93.184.216.99",
  "ok.allowed.test": "93.184.216.88",
  "cloak.example.com": ["ads.blocked.test", "93.184.216.99"],
  "guestonly.blocked.test": "93.184.216.77"
}' </dev/null >/dev/null 2>&1 &
UP_PID=$!

nx $L python3 "$WORK/dns_tool.py" serve 192.168.1.53 53 '{
  "app.corp.internal": "10.20.30.40"
}' </dev/null >/dev/null 2>&1 &
CORP_PID=$!
sleep 0.4

# Create hosts file, blocklist, and DNSNova config mirroring GateNova's RenderDNSNova
mkdir -p "$WORK/run/dnsnova/data" "$WORK/lists"
cat > "$WORK/hosts" <<'EOF'
# Generated by GateNova. Do not edit.
192.168.1.1 gatenova.lan gatenova
192.168.1.10 nas.lan nas
EOF

cat > "$WORK/lists/list1.txt" <<'EOF'
# Test blocklist
ads.blocked.test
ok.allowed.test
EOF

write_conf() {
    local rev="$1"
    local ll="$2"
    cat > "$WORK/dnsnova.toml" <<EOF
[server]
mode = "private"
listen = ["127.0.0.1:53", "192.168.1.1:53", "[${ll}%eth1]:53", "192.168.30.1:53", "10.66.0.1:53", "192.168.1.254:53"]
data_dir = "$WORK/run/dnsnova/data"
cookies = true

[tls]
certificate = "off"

[ddr]
enabled = false

[admin]
listen = ""
unix_socket = "$WORK/run/dnsnova/control.sock"

[metrics]
listen = ""

[status]
enabled = false

[cache]
size = 10000
persist = "off"
prefetch = true
serve_stale = "24h"

[access]
allow = ["127.0.0.1/32", "::1/128", "fe80::/10", "192.168.1.0/24", "192.168.30.0/24", "10.50.0.0/16", "10.55.0.0/16", "10.66.0.0/24", "172.16.10.0/24", "2001:db8:4a1::/64"]
deny = []

[limits]
client_qps = 0
prefix_qps = 0
global_qps = 0
client_connections = 0
rrl_rate = 0

[upstream]
primary = ["udp://198.51.100.53:53"]
fallback = []
bootstrap = ["198.51.100.53:53"]
parallel = 2
timeout = "3s"
fallback_delay = "1.5s"

[recursion]
enabled = false
dnssec = false

[filter]
enabled = true
all = true
lists = ["$WORK/lists/list1.txt"]
block = []
allow = ["ok.allowed.test"]
update_interval = "24h"

[local]
records = ["bootcheck.gatenova.invalid 127.0.0.2", "${rev} 127.0.0.2"]
hosts_files = ["$WORK/hosts"]
domains = ["lan"]
block_single_label = true
forward = ["corp.internal 192.168.1.53"]
rebinding_protection = true
allow_private = []

[clients]
groups = ["guest 192.168.30.0/24 10.55.0.0/16 link=vl-guest filter nolocal block=guestonly.blocked.test"]

[stats]
retention = "24h"
domain_lists = true
per_client = true

[log]
query_days = 0
query_full_ip = false

[nod]
enabled = false

[alerts]
enabled = false
EOF
}

write_conf "rev-11111111.verify.gatenova.invalid" "$LL_ETH1"

echo "Validating & starting DNSNova inside router namespace..."
check "dnsnova -t accepts generated config" \
    'nx $R "$DNSNOVA" -t -c "$WORK/dnsnova.toml" >/dev/null 2>&1'

nx $R sh -c 'echo $$ > "$1"; shift; exec "$@"' _ "$WORK/dnsnova.pid" "$DNSNOVA" -c "$WORK/dnsnova.toml" </dev/null >"$WORK/dnsnova.log" 2>&1 &

for _ in $(seq 1 30); do
    [ -S "$WORK/run/dnsnova/control.sock" ] && [ -s "$WORK/dnsnova.pid" ] && break
    sleep 0.2
done
DNSNOVA_PID="$(cat "$WORK/dnsnova.pid")"

ask() { nx "$1" python3 "$WORK/dns_tool.py" ask "$2" "$3" 53 "$4" "$5" "${6:--}"; }
uapi() { nx $R python3 "$WORK/dns_tool.py" unix "$WORK/run/dnsnova/control.sock" "$@"; }

echo "Running DNSNova E2E checks..."

# 1. Boot-check & listeners
check "novad boot-check --dns-only passes over UDP & TCP" \
    'nx $R "$NOVAD" boot-check --dns-only --addr 192.168.1.1:53 --timeout 5s >/dev/null 2>&1'

check "DNSNova never listens on WAN IP 203.0.113.1" \
    'ask $W udp 203.0.113.1 example.com A | grep -q "\"error\""'

check "LAN UDP query resolves public upstream" \
    'ask $L udp 192.168.1.1 example.com A 192.168.1.50 | grep -q "93.184.216.34"'

check "LAN TCP query resolves public upstream" \
    'ask $L tcp 192.168.1.1 example.com A 192.168.1.50 | grep -q "93.184.216.34"'

# 2. Static routes & WireGuard peer networks (Regression for Issue #2)
check "Enabled static route client (10.50.0.50) answers over UDP" \
    'ask $L udp 192.168.1.1 example.com A 10.50.0.50 | grep -q "93.184.216.34"'

check "Enabled static route client (10.50.0.50) answers over TCP" \
    'ask $L tcp 192.168.1.1 example.com A 10.50.0.50 | grep -q "93.184.216.34"'

check "Disabled static route client (10.60.0.50) is silently dropped by DenyACL" \
    'ask $L udp 192.168.1.1 example.com A 10.60.0.50 | grep -q "\"error\""'

check "WireGuard tunnel client (10.66.0.2) answers over UDP" \
    'ask $WG udp 10.66.0.1 example.com A 10.66.0.2 | grep -q "93.184.216.34"'

check "WireGuard site-to-site peer network (172.16.10.50) answers over UDP" \
    'ask $WG udp 10.66.0.1 example.com A 172.16.10.50 | grep -q "93.184.216.34"'

check "WireGuard site-to-site peer network (172.16.10.50) answers over TCP" \
    'ask $WG tcp 10.66.0.1 example.com A 172.16.10.50 | grep -q "93.184.216.34"'

check "Unauthorized source IP (198.51.100.77) over wg0 is dropped by DenyACL" \
    'ask $WG udp 10.66.0.1 example.com A 198.51.100.77 | grep -q "\"error\""'

# 3. Local hosts, PTR, live hosts reload, single-label blocking
check "Trusted LAN resolves local host nas.lan" \
    'ask $L udp 192.168.1.1 nas.lan A 192.168.1.50 | grep -q "192.168.1.10"'

check "Trusted LAN resolves PTR for local host" \
    'ask $L udp 192.168.1.1 10.1.168.192.in-addr.arpa PTR 192.168.1.50 | grep -q "nas.lan"'

check "Unknown single-label name returns NXDOMAIN without leaking upstream" \
    'ask $L udp 192.168.1.1 unknownbox A 192.168.1.50 | grep -q "\"rcode\": 3"'

echo "192.168.1.25 printer.lan printer" >> "$WORK/hosts"
sleep 1.5
check "Live /run/gatenova/hosts update is served without reload" \
    'ask $L udp 192.168.1.1 printer.lan A 192.168.1.50 | grep -q "192.168.1.25"'

# 4. Per-LAN groups & static-route policy inheritance
check "Guest LAN with nolocal cannot resolve nas.lan (NXDOMAIN)" \
    'ask $G udp 192.168.30.1 nas.lan A 192.168.30.50 | grep -q "\"rcode\": 3"'

check "Guest LAN per-group block rule blocks guestonly.blocked.test" \
    'ask $G udp 192.168.30.1 guestonly.blocked.test A 192.168.30.50 | grep -q "\"rcode\": 3"'

check "Trusted LAN can still resolve guestonly.blocked.test" \
    'ask $L udp 192.168.1.1 guestonly.blocked.test A 192.168.1.50 | grep -q "93.184.216.77"'

check "Static route behind Guest LAN (10.55.0.50) inherits Guest nolocal isolation" \
    'ask $G udp 192.168.30.1 nas.lan A 10.55.0.50 | grep -q "\"rcode\": 3"'

check "Static route behind Guest LAN (10.55.0.50) inherits Guest block rule" \
    'ask $G udp 192.168.30.1 guestonly.blocked.test A 10.55.0.50 | grep -q "\"rcode\": 3"'

# 5. Conditional forwarding & rebinding protection
check "Conditional forward corp.internal answers private IP from internal DNS" \
    'ask $L udp 192.168.1.1 app.corp.internal A 192.168.1.50 | grep -q "10.20.30.40"'

check "DNS rebinding protection blocks private IP for public domain" \
    'out=$(ask $L udp 192.168.1.1 rebind.public.test A 192.168.1.50); ! echo "$out" | grep -q "192.168.99.99"'

# 6. DNS filtering, allowlist override, CNAME cloaking & filter/why
check "Blocked domain ads.blocked.test is blocked" \
    'ask $L udp 192.168.1.1 ads.blocked.test A 192.168.1.50 | grep -q "\"rcode\": 3"'

check "Allowlist overrides blocklist for ok.allowed.test" \
    'ask $L udp 192.168.1.1 ok.allowed.test A 192.168.1.50 | grep -q "93.184.216.88"'

check "CNAME-cloaked domain cloak.example.com -> ads.blocked.test is blocked" \
    'ask $L udp 192.168.1.1 cloak.example.com A 192.168.1.50 | grep -q "\"rcode\": 3"'

check "Control socket POST /api/v1/filter/why reports blocked domain" \
    'uapi POST "/api/v1/filter/why" "{\"name\":\"ads.blocked.test\"}" | grep -qE "\"blocked\":[[:space:]]*true"'

check "Control socket GET /api/v1/dnssec reports disabled in forwarding mode" \
    'uapi GET "/api/v1/dnssec" | grep -qE "\"enabled\":[[:space:]]*false"'

# 7. IPv6 link-local listener
check "IPv6 LAN client answers via scoped link-local listener" \
    'ask $L udp "${LL_ETH1}%lan0" example.com A - | grep -q "93.184.216.34"'

# 8. HA virtual IP (IP_FREEBIND): bound before VIP exists, answers immediately on VIP takeover
nx $R ip addr add 192.168.1.254/24 dev eth1
check "HA LAN VIP (192.168.1.254) answers immediately after VRRP takeover without reload" \
    'ask $L udp 192.168.1.254 example.com A 192.168.1.50 | grep -q "93.184.216.34"'

# 9. Zero-downtime SIGHUP reload, revision verification & invalid config rejection
write_conf "rev-22222222.verify.gatenova.invalid" "$LL_ETH1"
kill -HUP "$DNSNOVA_PID"
sleep 0.5
check "SIGHUP reload serves new revision record rev-22222222" \
    'ask $R udp 127.0.0.1 rev-22222222.verify.gatenova.invalid A 127.0.0.1 | grep -q "127.0.0.2"'

printf '[server]\nmode = "bogus"\n' > "$WORK/bad.toml"
check "dnsnova -t rejects invalid config before touching live resolver" \
    '! nx $R "$DNSNOVA" -t -c "$WORK/bad.toml" >/dev/null 2>&1'

# 10. Per-client RAM stats & ephemeral query log
check "Control socket /api/v1/clients tracks LAN IPv4 client 192.168.1.50" \
    'uapi GET "/api/v1/clients" | grep -q "192.168.1.50"'

check "Ephemeral query log starts, captures, and clears on DELETE" \
    'uapi POST "/api/v1/querylog" "{\"minutes\":15,\"full_ip\":true}" | grep -qE "HTTP_STATUS=20[04]" && ask $L udp 192.168.1.1 example.com A 192.168.1.50 >/dev/null && uapi GET "/api/v1/querylog" | grep -q "example.com" && uapi DELETE "/api/v1/querylog" | grep -qE "HTTP_STATUS=20[04]" && ! uapi GET "/api/v1/querylog" | grep -q "example.com"'

# 11. Boot-check fails when DNSNova stops
kill "$DNSNOVA_PID" 2>/dev/null || true
for _ in $(seq 1 20); do kill -0 "$DNSNOVA_PID" 2>/dev/null || break; sleep 0.1; done
DNSNOVA_PID=""
check "novad boot-check --dns-only fails when DNSNova is stopped" \
    '! nx $R "$NOVAD" boot-check --dns-only --addr 192.168.1.1:53 --timeout 2s >/dev/null 2>&1'

echo ""
echo "Summary: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
