#!/usr/bin/env python3
"""End-to-end test of a GateNova disk image in QEMU, against real kernels,
systemd, networkd, pppd, dnsmasq, miniupnpd and WireGuard.

    sudo python3 test/qemu/run.py ROUTER.raw WORLD.raw [--update DIR [--broken DIR]]

ROUTER.raw is the image from `make image`, WORLD.raw the peer VM from
test/qemu/world (`cd test/qemu/world && mkosi build`). With --update, DIR
holds the files of a newer release as `make release-assets` makes them
(gatenova-<v>.root.raw.xz, gatenova-<v>.efi, SHA256SUMS and its signature
SHA256SUMS.gpg), and the router is updated to it. That needs images built
with GN_UPDATE_URL=http://198.51.100.10/updates/ and GN_UPDATE_KEY set to
the public key that signed SHA256SUMS. With --broken, a third release is
installed next, its system partition is then damaged, and the router must
go back to the version before it by itself.

The router's three NICs are cabled to the world VM: enp0s4 to a PPPoE ISP,
enp0s5 to a DHCP ISP (the WAN found at first boot), enp0s6 to the LAN (with
the guest network on VLAN 30). Without KVM it takes about 15 minutes.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qvm  # noqa: E402

PASSWORD = "Gn-qemu-test-2026"
R = qvm.QGA("router")
W = qvm.QGA("world")
passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
        print(f"  PASS  {name}", flush=True)
    else:
        failed.append(name)
        print(f"  FAIL  {name}" + (f"\n        {detail.strip()[:2000]}" if detail else ""), flush=True)


def rsh(cmd, timeout=120):
    return R.sh(cmd, timeout=timeout)


def wsh(cmd, timeout=120):
    return W.sh(cmd, timeout=timeout)


def ns(name, cmd, timeout=120):
    """Run cmd in a namespace of the world VM."""
    return wsh(f"ip netns exec {name} sh -c {shlex.quote(cmd)}", timeout=timeout)


def until(fn, timeout=60, every=2):
    deadline = time.time() + timeout
    while True:
        r = fn()
        if r or time.time() > deadline:
            return r
        time.sleep(every)


def api(method, path, body=None, timeout=90, jar="/run/gn-world/jar"):
    """Call the web API from the LAN client, as a browser would."""
    cmd = (f"curl -sk -m {timeout} -c {jar} -b {jar} -H X-GateNova:1 "
           f"-H Content-Type:application/json -X {method} -w '\\n%{{http_code}}' ")
    if body is not None:
        wsh("cat > /run/gn-world/body.json <<'EOF'\n" + json.dumps(body) + "\nEOF")
        cmd += "--data-binary @/run/gn-world/body.json "
    _, out = ns("lan", cmd + f"https://192.168.1.1/api{path}", timeout=timeout + 10)
    text, _, code = out.rstrip("\n").rpartition("\n")
    try:
        return int(code), json.loads(text) if text else None
    except ValueError:
        return 0, out


def totp_code(secret, offset=0):
    """Return a 6-digit RFC 6238 TOTP code for a base32 secret."""
    if offset == 0 and time.time() % 30 >= 28:
        time.sleep(3)
    s = secret.strip().upper().replace(" ", "")
    s += "=" * ((8 - len(s) % 8) % 8)
    key = base64.b32decode(s)
    counter = int(time.time() // 30) + offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def dhcp(nsname, ifname):
    """Get a lease; returns the address actually configured on ifname."""
    ns(nsname, f"udhcpc -i {ifname} -n -q -t 15 -T 2 -s /usr/local/bin/gn-udhcpc")
    out = ns(nsname, f"ip -4 -br addr show {ifname}")[1].split()
    return out[2].split("/")[0] if len(out) > 2 else ""


def http_get(nsname, url, timeout=5):
    return ns(nsname, f"curl -s -m {timeout} {shlex.quote(url)}")[1].strip()


def apply(cand):
    code, res = api("PUT", "/v1/candidate", cand)
    if code != 200:
        return code, res
    code, res = api("POST", "/v1/apply", {}, timeout=180)
    if code == 200 and isinstance(res, dict) and res.get("confirm"):
        # The browser that applied keeps working: confirm from it.
        code, res = api("POST", "/v1/confirm", {})
    return code, res


def wait_booted(timeout=900):
    R.wait(timeout=timeout)
    _, state = rsh("systemctl is-system-running --wait", timeout=600)
    _, ver = rsh(". /etc/os-release; echo $IMAGE_VERSION")
    return state.strip(), ver.strip()


def reboot_router(timeout=900):
    try:
        R.sh("systemctl reboot", timeout=10)
    except Exception:
        pass
    time.sleep(20)
    return wait_booted(timeout)


# ---------------------------------------------------------------------------

def test_boot():
    print("First boot", flush=True)
    state, ver = wait_booted()
    _, failed_units = rsh("systemctl --failed --no-legend --plain")
    check("system reaches running", state == "running", state + "\n" + failed_units)
    _, out = rsh("findmnt -no FSTYPE,OPTIONS /")
    check("root is read-only erofs", out.startswith("erofs") and "ro," in out, out)
    # (qemu-ga logs each command it runs, this one included: skip its lines)
    _, out = rsh("journalctl -b --no-pager | grep -v qemu-ga | grep -E 'Failed to start|Failed at step' || true")
    check("no service failed to start during boot", out.strip() == "", out)
    _, out = rsh("findmnt -no SOURCE /persist; lsblk -no PARTLABEL $(findmnt -no SOURCE /persist)")
    check("settings partition created and mounted", "gn-persist" in out, out)
    # The image ships one slot only as large as its contents; first boot
    # grows it and adds the empty one, both the full 1.5 GB.
    _, out = rsh("lsblk -lbno PARTTYPE,PARTLABEL,SIZE /dev/vda")
    slots = [line.split() for line in out.splitlines() if line.startswith("4f68bce3-e8cd-4db1-96e7-fbcaf984b709")]
    labels = sorted(s[1] for s in slots if len(s) == 3)
    check("first boot lays out two full-size system slots",
          len(slots) == 2 and all(s[-1] == str(1536 << 20) for s in slots) and
          labels[0] == "_empty" and labels[1].startswith("gatenova_"), out)
    _, out = rsh("journalctl -b -o cat | grep 'WAN detected'")
    check("first boot picks the port with a DHCP server as WAN", "nic=enp0s5" in out, out)
    _, out = rsh("ip -4 -br addr show enp0s5")
    check("WAN has a DHCP address", "11.0.0." in out, out)
    time.sleep(5)
    _, out = rsh("systemctl show -p NRestarts --value gatenova-console@ttyS0 gatenova-console@tty1")
    check("console menus run on tty1 and the serial port", out.split() == ["0", "0"], out)
    _, out = rsh("nft list tables")
    check("firewall loaded", "table inet gatenova" in out, out)
    _, out = rsh("systemctl is-enabled fstrim.timer")
    check("weekly trim enabled (frees thin VM disks)", out.strip() == "enabled", out)
    # What a Proxmox backup with the guest agent on does: freeze the file
    # systems for a moment, then thaw them.
    try:
        frozen = R.call("guest-fsfreeze-freeze", timeout=60)
        thawed = R.call("guest-fsfreeze-thaw", timeout=60)
        st = R.call("guest-fsfreeze-status", timeout=60)
        ok, detail = frozen >= 1 and thawed == frozen and st == "thawed", f"{frozen} {thawed} {st}"
    except RuntimeError as e:
        try:
            R.call("guest-fsfreeze-thaw", timeout=60)
        except RuntimeError:
            pass
        ok, detail = False, str(e)
    check("guest agent freezes and thaws the file systems (backups)", ok, detail)
    _, out = rsh("bootctl list --no-pager 2>/dev/null | grep -E 'title|id:'")
    check("boot menu shows GateNova and its version", f"GateNova {ver}" in out and f"gatenova_{ver}.efi" in out, out)


def test_lan_and_setup():
    print("LAN and setup", flush=True)
    ip = until(lambda: dhcp("lan", "lan0"), 60)
    check("LAN client gets an address", ip.startswith("192.168.1."), ip)
    out = http_get("lan", "http://198.51.100.10/ip")
    check("LAN client reaches the internet", out.startswith("isp2 11.0.0."), out)
    _, out = ns("lan", "curl -s -m5 -o /dev/null -w '%{http_code} %{redirect_url}' http://192.168.1.1/")
    check("http redirects to https", out.startswith(("301 https://192.168.1.1", "307 https://192.168.1.1")), out)
    code, st = api("GET", "/auth")
    if code == 200 and st.get("setup_required"):
        name, (code, st) = "admin account created", api("POST", "/auth/setup", {"username": "admin", "password": PASSWORD})
    else:
        name, (code, st) = "admin signs in", api("POST", "/auth/login", {"username": "admin", "password": PASSWORD})
    check(name, code == 200 and st.get("authenticated"), str(st))


def wg_keys(nsname):
    _, priv = wsh(f"umask 077; wg genkey | tee /run/gn-world/{nsname}.key")
    _, pub = wsh(f"wg pubkey < /run/gn-world/{nsname}.key")
    return priv.strip(), pub.strip()


def test_full_config():
    print("Full configuration", flush=True)
    code, st = api("GET", "/v1/state")
    c = st["running"]
    code, keys = api("POST", "/v1/wireguard/keys", {})
    _, phone_pub = wg_keys("phone")
    _, branch_pub = wg_keys("branch")
    wan1 = c["wans"][0]
    wan1["monitor"] = ["198.51.100.10"]
    wan1["ipv6"]["enabled"] = False
    c["wans"].append({
        "id": "wan2", "name": "PPPoE ISP", "device": "enp0s4", "type": "pppoe", "enabled": True,
        "pppoe": {"username": "gn-test", "password": "gn-pass"}, "ipv6": {"enabled": False},
        "priority": 2, "weight": 1, "monitor": ["198.51.100.10"],
        "qos": {"enabled": False, "download_mbps": 0, "upload_mbps": 0}})
    c["multiwan"] = {"mode": "failover", "interval_sec": 2, "fail_count": 2}
    lan = c["lans"][0]
    lan["devices"] = ["enp0s6"]
    lan["ipv6"]["enabled"] = False
    c["lans"].append({
        "id": "guest", "name": "Guest", "role": "guest", "devices": [], "vlan": 30, "parent": "enp0s6",
        "address": "10.30.0.1/24", "ipv6": {"enabled": False, "subnet_id": 1},
        "dhcp": {"enabled": True, "start": "10.30.0.100", "end": "10.30.0.200", "lease_hours": 4,
                 "static_leases": []}})
    c["wireguard"].update({
        "enabled": True, "private_key": keys["private_key"], "public_key": keys["public_key"],
        "endpoint": "vpn.example.net",
        "peers": [
            {"id": "phone", "name": "Phone", "enabled": True, "kind": "device", "public_key": phone_pub,
             "preshared_key": "", "address": "10.66.0.2/32", "networks": [], "endpoint": "",
             "keepalive": 0, "full_tunnel": False},
            {"id": "branch", "name": "Branch office", "enabled": True, "kind": "site",
             "public_key": branch_pub, "preshared_key": "", "address": "", "networks": ["10.99.0.0/24"],
             "endpoint": "13.0.1.2:51820", "keepalive": 25, "full_tunnel": False}]})
    c["upnp"] = {"enabled": True, "wan": "wan1", "lans": ["lan"]}
    c["notify"]["webhooks"] = [{"id": "hook", "name": "Test hook", "enabled": True, "format": "json",
                                "url": "http://198.51.100.10/hook"}]
    c["notify"]["events"]["config_change"] = True
    c["syslog"] = {"enabled": True, "server": "198.51.100.10", "port": 514, "protocol": "udp"}
    code, res = apply(c)
    check("full configuration applies", code == 200, f"{code} {res}")
    return keys["public_key"]


def wan2_addr():
    return rsh("ip -4 -br addr show ppp-wan2 2>/dev/null")[1]


def test_wans():
    print("WANs", flush=True)
    out = until(lambda: "12.0.0." in wan2_addr() and wan2_addr(), 90)
    check("PPPoE WAN comes up", bool(out), wan2_addr())
    _, out = rsh("networkctl list --no-legend")
    check("networkd manages the ports", "enp0s6" in out and "configured" in out, out)

    def status():
        code, st = api("GET", "/v1/status")
        return {w["id"]: w["state"] for w in st.get("wans", [])} if code == 200 else {}
    st = until(lambda: (s := status()) and all(v == "up" for v in s.values()) and len(s) == 2 and s, 60)
    check("both WANs report up", bool(st), str(status()))
    out = http_get("lan", "http://198.51.100.10/ip")
    check("failover mode uses the primary WAN", out.startswith("isp2"), out)
    wsh("ip netns exec isp2 ip link set up0 down")
    out = until(lambda: (o := http_get("lan", "http://198.51.100.10/ip")).startswith("isp1") and o, 60)
    check("traffic fails over to PPPoE when the primary ISP goes down", bool(out),
          http_get("lan", "http://198.51.100.10/ip"))
    wsh("ip netns exec isp2 ip link set up0 up")
    out = until(lambda: (o := http_get("lan", "http://198.51.100.10/ip")).startswith("isp2") and o, 90)
    check("traffic returns when the primary ISP is back", bool(out))
    posts = until(lambda: wsh("cat /run/gn-world/isp*-posts.log 2>/dev/null")[1], 30)
    check("webhook notification delivered", "/hook" in posts, posts)


def test_vlan_guest():
    print("Guest VLAN", flush=True)
    _, out = rsh("ip -d -br link show | grep -i vlan; cat /proc/net/vlan/config 2>/dev/null")
    check("802.1Q interface on the LAN port", "30" in out, out)
    ip = until(lambda: dhcp("guest", "g30"), 60)
    check("guest gets an address on VLAN 30", ip.startswith("10.30.0."), ip)
    out = http_get("guest", "http://198.51.100.10/ip")
    check("guest reaches the internet", out.startswith("isp"), out)
    lan_ip = wsh("cat /run/gn-world/lease-lan0")[1].strip()
    code = ns("guest", f"curl -s -m 3 -o /dev/null http://{lan_ip}:1/")[0]
    check("guest cannot reach the LAN", code == 28, f"curl exit {code}")
    code = ns("guest", "curl -sk -m 3 -o /dev/null https://10.30.0.1/")[0]
    check("guest cannot reach the web interface", code == 28, f"curl exit {code}")


def test_wireguard(router_pub):
    print("WireGuard", flush=True)
    _, out = rsh("ls -l /run/systemd/network/ | grep -i netdev; stat -c '%U:%G %a' /run/systemd/network/*wg*.netdev")
    check("WireGuard key file readable only by root and systemd-network",
          "root:systemd-network 640" in out, out)
    wan = rsh("ip -4 -br addr show enp0s5")[1].split()[2].split("/")[0]
    ns("phone", "ip link del wg0 2>/dev/null; ip link add wg0 type wireguard && ip addr add 10.66.0.2/32 dev wg0 && "
                f"wg set wg0 private-key /run/gn-world/phone.key peer {router_pub} "
                f"endpoint {wan}:51820 allowed-ips 10.66.0.0/24,192.168.1.0/24 persistent-keepalive 5 && "
                "ip link set wg0 up && ip route add 192.168.1.0/24 dev wg0 && ip route add 10.66.0.0/24 dev wg0")
    out = until(lambda: ns("phone", "ping -c1 -W2 192.168.1.1")[0] == 0, 30)
    check("phone reaches the LAN through the tunnel", out, ns("phone", "wg show")[1])
    ns("branch", "ip link del wg0 2>/dev/null; ip link add wg0 type wireguard && ip addr add 10.66.0.3/32 dev wg0 && "
                 f"wg set wg0 listen-port 51820 private-key /run/gn-world/branch.key peer {router_pub} "
                 "allowed-ips 10.66.0.0/24,192.168.1.0/24 && "
                 "ip link set wg0 up && ip route add 192.168.1.0/24 dev wg0 && ip route add 10.66.0.0/24 dev wg0")
    out = until(lambda: ns("lan", "ping -c1 -W2 10.99.0.1")[0] == 0, 60)
    check("LAN reaches the branch office network (site-to-site)", out,
          rsh("wg show")[1] + ns("branch", "wg show")[1])


def test_upnp_syslog_offload():
    print("UPnP, syslog, flow offload", flush=True)
    _, out = rsh("systemctl is-active gatenova-upnp")
    check("miniupnpd runs under systemd", out.strip() == "active", out)
    lan_ip = wsh("cat /run/gn-world/lease-lan0")[1].strip()
    code, out = ns("lan", f"upnpc -e qemu -a {lan_ip} 8080 9180 TCP", timeout=60)
    check("LAN client opens a port with UPnP", code == 0 and "is redirected" in out, out)
    wsh("ip netns exec lan sh -c 'cd /tmp && python3 -m http.server 8080 >/dev/null 2>&1 &'")
    wan = rsh("ip -4 -br addr show enp0s5")[1].split()[2].split("/")[0]
    code = until(lambda: ns("isp2", f"curl -s -m 3 -o /dev/null http://{wan}:9180/")[0] == 0, 20)
    check("UPnP port is reachable from the internet", code)
    logs = until(lambda: wsh("cat /run/gn-world/isp*-syslog.log 2>/dev/null")[1], 30)
    check("system log forwarded to the syslog server", "gatenova" in logs.lower() or "novad" in logs, logs[-500:])
    _, out = rsh("nft list flowtables")
    check("flow offload table loaded", "flowtable" in out, out)
    lan_ip = wsh("cat /run/gn-world/lease-lan0")[1].strip()

    def usage():
        code, devs = api("GET", "/v1/devices")
        d = [x for x in devs if x.get("ip") == lan_ip] if code == 200 else []
        return d[0]["today"]["rx"] + d[0]["today"]["tx"] if d else 0
    before = usage()
    # 24 MB over one connection, slowly enough to look at it mid-way.
    wsh("ip netns exec lan sh -c 'curl -s -m 60 --limit-rate 3M -o /dev/null http://198.51.100.10/big "
        "> /dev/null 2>&1 &'")
    time.sleep(4)
    _, out = rsh("conntrack -L -p tcp --dport 80 2>/dev/null | grep 198.51.100.10")
    check("the download is offloaded to the flowtable", "[OFFLOAD]" in out, out)
    time.sleep(12)
    after = until(lambda: (u := usage()) - before > 20_000_000 and u, 60)
    check("offloaded traffic still counts in device usage", bool(after),
          f"before {before}, after {usage()}")


def ssh_pty(args, replies=None):
    """Run ssh inside a PTY with a controlling terminal in the lan namespace, feeding prompt replies and '9' to log out."""
    script = r"""
import json, os, pty, select, signal, sys, time
args, replies = json.loads(sys.argv[1]), json.loads(sys.argv[2])
pid, master = pty.fork()
if pid == 0:
    try:
        os.execvp(args[0], args)
    except OSError as e:
        sys.stderr.write(str(e) + "\n")
        os._exit(127)
buf = bytearray()
sent = [False] * len(replies)
logged_out = False
status = None
deadline = time.time() + 20
try:
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            text = buf.decode("utf-8", "replace")
            low = text.lower()
            for i, (needle, reply) in enumerate(replies):
                if not sent[i] and needle.lower() in low:
                    os.write(master, (reply + "\n").encode())
                    sent[i] = True
            if not logged_out and "Log out" in text:
                os.write(master, b"9")
                logged_out = True
        wpid, st = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            status = st
            break
    if status is None:
        end = time.time() + 1
        while time.time() < end:
            wpid, st = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                status = st
                break
            time.sleep(0.05)
    if status is None:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        end = time.time() + 3
        while time.time() < end:
            wpid, st = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                status = st
                break
            time.sleep(0.1)
        if status is None:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            _, status = os.waitpid(pid, 0)
finally:
    os.close(master)
sys.stdout.write(buf.decode("utf-8", "replace"))
rc = os.waitstatus_to_exitcode(status) if status is not None else 1
sys.exit(rc if rc >= 0 else 128 - rc)
"""
    wsh("cat > /run/gn-world/ssh_pty.py <<'EOF'\n" + script + "\nEOF")
    cmd = f"python3 /run/gn-world/ssh_pty.py {shlex.quote(json.dumps(args))} {shlex.quote(json.dumps(replies or []))}"
    return ns("lan", cmd, timeout=40)


def test_ssh():
    print("SSH", flush=True)
    _, svc = rsh("systemctl is-active gatenova-ssh || true")
    _, listen = rsh("ss -ltnH 'sport = :22'")
    check("SSH is off by default", svc.strip() != "active" and listen.strip() == "", f"{svc} {listen}")

    code, st = api("GET", "/v1/state")
    c = st["running"]
    c["management"]["ssh"] = {"enabled": True, "port": 22, "keys_only": False}
    code, res = apply(c)
    up = until(lambda: rsh("ss -ltnH 'sport = :22'")[1].strip(), 30)
    check("SSH turns on and listens on port 22", code == 200 and bool(up), f"{code} {res} {up}")

    wsh("rm -f /run/gn-world/ssh_admin /run/gn-world/ssh_admin.pub && ssh-keygen -q -t ed25519 -N '' -f /run/gn-world/ssh_admin")
    _, pub = wsh("cat /run/gn-world/ssh_admin.pub")
    code, res = api("POST", "/auth/ssh-keys", {"key": pub.strip()})
    base = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5"]
    rc, out = ssh_pty(base + ["-tt", "-o", "BatchMode=yes", "-i", "/run/gn-world/ssh_admin", "admin@192.168.1.1"])
    check("admin signs in over SSH with a public key and gets the console menu",
          code == 200 and "Log out" in out and rc == 0, f"key={code} rc={rc}\n{out[-800:]}")

    rc, out = ns("lan", "ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                        "-o ConnectTimeout=5 -i /run/gn-world/ssh_admin admin@192.168.1.1 id")
    check("SSH refuses remote command execution", rc != 0 and "uid=" not in out, f"rc={rc} {out}")

    # Use a second admin account for TOTP so admin remains password-only for later reboot/update tests.
    jar2 = "/run/gn-world/jar-sshadmin"
    wsh(f"rm -f {jar2}")
    api("POST", "/auth/users", {"username": "sshadmin", "role": "admin", "password": PASSWORD})
    api("POST", "/auth/login", {"username": "sshadmin", "password": PASSWORD}, jar=jar2)
    tcode, totp = api("POST", "/auth/totp/start", {}, jar=jar2)
    secret = totp.get("secret", "") if isinstance(totp, dict) else ""
    # Enable TOTP with the previous 30s step so the current step stays unused
    # for the immediate SSH sign-in (replay protection rejects step reuse).
    rem = time.time() % 30
    if rem >= 25:
        time.sleep(32 - rem)
    elif rem < 2:
        time.sleep(2 - rem)
    ecode, _ = api("POST", "/auth/totp/enable", {"code": totp_code(secret, -1)}, jar=jar2) if secret else (0, None)
    otp = totp_code(secret, 0) if secret else ""
    rc, out = ssh_pty(
        base + ["-tt", "-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=keyboard-interactive,password", "sshadmin@192.168.1.1"],
        [("password:", PASSWORD), ("authenticator", otp)],
    )
    check("admin with two-step verification signs in over SSH",
          tcode == 200 and ecode == 200 and "Log out" in out and rc == 0, f"t={tcode}/{ecode} rc={rc}\n{out[-800:]}")
    api("DELETE", "/auth/users/sshadmin")

    api("POST", "/auth/users", {"username": "viewuser", "role": "viewer", "password": PASSWORD})
    rc, out = ssh_pty(
        base + ["-tt", "-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=keyboard-interactive,password",
                "-o", "NumberOfPasswordPrompts=1", "viewuser@192.168.1.1"],
        [("password:", PASSWORD)],
    )
    check("read-only account cannot sign in over SSH", rc != 0 and "Log out" not in out, f"rc={rc}\n{out[-400:]}")
    api("DELETE", "/auth/users/viewuser")

    wan = rsh("ip -4 -br addr show enp0s5")[1].split()[2].split("/")[0]
    wcode = ns("isp2", f"curl -s -m 3 -o /dev/null http://{wan}:22/")[0]
    check("WAN cannot reach SSH", wcode == 28, f"curl exit {wcode}")
    gcode = ns("guest", "curl -s -m 3 -o /dev/null http://10.30.0.1:22/")[0]
    check("guest network cannot reach SSH", gcode == 28, f"curl exit {gcode}")

    code, st = api("GET", "/v1/state")
    c = st["running"]
    c["management"]["ssh"]["enabled"] = False
    code, res = apply(c)
    down = until(lambda: rsh("ss -ltnH 'sport = :22'")[1].strip() == "", 30)
    check("SSH stops listening when turned off", code == 200 and bool(down), f"{code} {res}")


def test_persistence():
    print("Reboot", flush=True)
    state, ver = reboot_router()
    check("router comes back after a reboot", state == "running", state)
    code, st = api("POST", "/auth/login", {"username": "admin", "password": PASSWORD})
    check("admin account survived the reboot", code == 200, str(st))
    code, st = api("GET", "/v1/state")
    check("settings survived the reboot", code == 200 and len(st["running"]["wans"]) == 2, str(st)[:300])
    out = until(lambda: "12.0.0." in wan2_addr(), 120)
    check("PPPoE reconnects after the reboot", out, wan2_addr())


def test_power_off():
    print("Power off", flush=True)
    err = ""
    try:
        R.call("guest-shutdown", timeout=30)
    except RuntimeError as e:
        err = str(e)
    except OSError:
        pass  # no answer: it is going down
    check("powers off when the hypervisor asks through the guest agent",
          not err and until(lambda: not qvm.running("router"), 120), err)


def test_update(version):
    print(f"Update to {version}", flush=True)
    code, info = api("GET", "/v1/system/update")
    check("update offered", code == 200 and version in json.dumps(info), str(info))
    code, res = api("POST", "/v1/system/update", {}, timeout=1500)
    check("update installs", code == 200, str(res)[-1500:])
    state, ver = reboot_router()
    check("router boots the new version", state == "running" and ver == version, f"{state} {ver}")
    _, out = rsh("src=$(findmnt -no SOURCE /); echo $src $(lsblk -no PARTLABEL $src)")
    check("new version runs from the other slot", f"gatenova_{version}" in out, out)
    time.sleep(30)
    _, out = rsh("systemctl is-active gatenova-boot-check systemd-bless-boot; ls /efi/EFI/Linux/ /boot/EFI/Linux/ 2>/dev/null")
    check("new version marked good (boot counter removed)", f"gatenova_{version}.efi" in out, out)
    code, st = api("POST", "/auth/login", {"username": "admin", "password": PASSWORD})
    code, st = api("GET", "/v1/state")
    check("settings survived the update", code == 200 and len(st["running"]["wans"]) == 2, str(st)[:300])


def upload(path, timeout=1500):
    """Upload a file to the update page from the LAN client, as the browser does."""
    cmd = (f"curl -sk -m {timeout} -c /run/gn-world/jar -b /run/gn-world/jar -H X-GateNova:1 "
           f"-H Content-Type:application/octet-stream --data-binary @{path} -w '\\n%{{http_code}}' "
           "https://192.168.1.1/api/v1/system/update/upload")
    _, out = ns("lan", cmd, timeout=timeout + 10)
    text, _, code = out.rstrip("\n").rpartition("\n")
    try:
        return int(code), json.loads(text)
    except ValueError:
        return 0, out


def test_broken_update(version, previous):
    print(f"Update to {version} from a file, which then cannot start", flush=True)
    # The update file, uploaded from the browser (no update server needed):
    # an older one is refused, the newer one checked and installed.
    code, res = upload(f"/srv/updates-disk/first/gatenova-{previous}.update")
    check("update file of the running version refused", code == 409, f"{code} {res}")
    code, res = upload(f"/srv/updates-disk/second/gatenova-{version}.update")
    check("update file uploaded and its signature checked", code == 200 and res.get("version") == version and res.get("signed"), f"{code} {res}")
    code, res = api("POST", "/v1/system/update/staged", {"version": version}, timeout=1500)
    check("uploaded update installs", code == 200, str(res)[-1500:])
    _, out = rsh("ls /var/lib/gatenova/update 2>&1 | head -1")
    check("uploaded files removed after installing", "No such file" in out, out)
    # Damage the new system partition, as a bad write or a broken build
    # would: the new version cannot mount its root file system.
    _, out = rsh(f"dev=$(blkid -t PARTLABEL=gatenova_{version} -o device); echo $dev; "
                 "dd if=/dev/zero of=$dev bs=4096 count=1 conv=notrunc,fsync 2>&1")
    # Three failed tries, each ending in a reboot, then the previous version.
    state, ver = reboot_router(timeout=2400)
    _, entries = rsh("ls /boot/EFI/Linux/ /efi/EFI/Linux/ 2>/dev/null")
    check("a version that cannot start is given up after three tries", ver == previous and
          f"gatenova_{version}+0-3.efi" in entries, f"{state} {ver}\n{out}\n{entries}")
    code, st = api("POST", "/auth/login", {"username": "admin", "password": PASSWORD})
    code, st = api("GET", "/v1/state")
    check("settings intact after going back", code == 200 and len(st["running"]["wans"]) == 2, str(st)[:300])


def updates_disk(dirs):
    """An ext4 image with one directory per release: first, second, ..."""
    img = os.path.join(qvm.STATE, "updates.img")
    stage = tempfile.mkdtemp(dir=qvm.STATE)
    size = 64 << 20
    for name, d in zip(("first", "second"), dirs):
        os.makedirs(os.path.join(stage, name))
        for f in os.listdir(d):
            src, dst = os.path.join(d, f), os.path.join(stage, name, f)
            try:
                os.link(src, dst)
            except OSError:  # another file system, such as a tmpfs /tmp
                shutil.copyfile(src, dst)
            size += os.path.getsize(os.path.join(d, f)) * 2
    subprocess.run(["truncate", "-s", str(size), img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "gn-updates", "-d", stage, img], check=True)
    subprocess.run(["rm", "-rf", stage], check=True)
    return img


def release_version(d):
    return next(f for f in os.listdir(d) if f.endswith(".efi"))[len("gatenova-"):-len(".efi")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("router")
    ap.add_argument("world")
    ap.add_argument("--update", metavar="DIR")
    ap.add_argument("--broken", metavar="DIR")
    ap.add_argument("--keep", action="store_true", help="leave the VMs running")
    a = ap.parse_args()
    os.makedirs(qvm.STATE, exist_ok=True)
    for f in ("router.qcow2", "world.qcow2", "router-vars.fd", "world-vars.fd"):
        if os.path.exists(qvm.path(f)):
            os.remove(qvm.path(f))
    version = broken = updates = None
    if a.update:
        updates = updates_disk([a.update] + ([a.broken] if a.broken else []))
        version = release_version(a.update)
        broken = release_version(a.broken) if a.broken else None
    t0 = time.time()
    qvm.start(a.router, a.world, updates)
    try:
        test_boot()
        test_lan_and_setup()
        router_pub = test_full_config()
        test_wans()
        test_vlan_guest()
        test_wireguard(router_pub)
        test_upnp_syslog_offload()
        test_ssh()
        test_persistence()
        if version:
            test_update(version)
        if broken:
            test_broken_update(broken, version)
        test_power_off()
    finally:
        if not a.keep:
            qvm.stop_vm("router")
            qvm.stop_vm("world")
    print(f"\n{passed} passed, {len(failed)} failed in {int(time.time() - t0)}s")
    for f in failed:
        print("  FAILED:", f)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
