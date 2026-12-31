"""QEMU plumbing for test/qemu/run.py: start the router and world VMs, wire
their NICs together, and run commands in them through qemu-guest-agent.

Usable on its own while debugging:

    python3 test/qemu/qvm.py start ROUTER.raw WORLD.raw [UPDATES.img]
    python3 test/qemu/qvm.py exec router 'systemctl --failed'
    python3 test/qemu/qvm.py exec world 'ip netns exec lan ip -br a'
    python3 test/qemu/qvm.py push router build/novad /run/novad
    python3 test/qemu/qvm.py stop
"""
import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

STATE = os.environ.get("GN_QEMU_DIR", "/tmp/gn-qemu")
OVMF_CODE = next((p for p in ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/ovmf/OVMF.fd",
                              "/usr/share/OVMF/OVMF_CODE.fd") if os.path.exists(p)), None)
OVMF_VARS = next((p for p in ("/usr/share/OVMF/OVMF_VARS_4M.fd", "/usr/share/OVMF/OVMF_VARS.fd")
                  if os.path.exists(p)), None)

# Router NIC i is cabled to world NIC i. Router MACs end in 0a:0i, world 0f:0i.
LINKS = 3


def path(*p):
    return os.path.join(STATE, *p)


def kvm():
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


def start_vm(name, disk, mac_prefix, port_base, peer_base, mem, extra_disks=(), disk_size="8G"):
    overlay = path(f"{name}.qcow2")
    if not os.path.exists(overlay):
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "raw", "-b",
                        os.path.abspath(disk), overlay, disk_size], check=True)
    vars_fd = path(f"{name}-vars.fd")
    if not os.path.exists(vars_fd):
        shutil.copy(OVMF_VARS, vars_fd)
    cmd = ["qemu-system-x86_64", "-name", name, "-machine", "q35", "-m", str(mem),
           "-smp", "2" if kvm() else "1", "-display", "none", "-daemonize",
           "-pidfile", path(f"{name}.pid"),
           "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
           "-drive", f"if=pflash,format=raw,file={vars_fd}",
           "-drive", f"if=virtio,format=qcow2,file={overlay}",
           "-serial", f"file:{path(name + '-serial.log')}",
           "-chardev", f"socket,id=qga,path={path(name + '-qga.sock')},server=on,wait=off",
           "-device", "virtio-serial", "-device", "virtserialport,chardev=qga,name=org.qemu.guest_agent.0",
           "-object", "rng-random,id=rng,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng"]
    if kvm():
        cmd += ["-enable-kvm", "-cpu", "host"]
    for d in extra_disks:
        cmd += ["-drive", f"if=virtio,format=raw,readonly=on,file={os.path.abspath(d)}"]
    for i in range(1, LINKS + 1):
        cmd += ["-netdev", f"dgram,id=n{i},local.type=inet,local.host=127.0.0.1,local.port={port_base + i},"
                           f"remote.type=inet,remote.host=127.0.0.1,remote.port={peer_base + i}",
                "-device", f"virtio-net-pci,netdev=n{i},mac={mac_prefix}:0{i}"]
    subprocess.run(cmd, check=True)


def running(name):
    try:
        os.kill(int(open(path(f"{name}.pid")).read()), 0)
        return True
    except (FileNotFoundError, ProcessLookupError, ValueError):
        return False


def stop_vm(name):
    try:
        pid = int(open(path(f"{name}.pid")).read())
        os.kill(pid, signal.SIGKILL)
        for _ in range(50):
            os.kill(pid, 0)
            time.sleep(0.1)
    except (FileNotFoundError, ProcessLookupError, ValueError):
        pass


class QGA:
    """Minimal qemu-guest-agent client."""

    def __init__(self, name):
        self.sock_path = path(f"{name}-qga.sock")
        self.sock = None
        self.buf = b""

    def _connect(self, timeout):
        deadline = time.time() + timeout
        while True:
            try:
                s = socket.socket(socket.AF_UNIX)
                s.connect(self.sock_path)
                s.settimeout(5)
                self.sock, self.buf = s, b""
                sid = int(time.time() * 1000) % 100000000
                # guest-sync-delimited flushes whatever a previous client left behind.
                s.sendall(b"\xff" + json.dumps({"execute": "guest-sync-delimited",
                                                "arguments": {"id": sid}}).encode())
                while True:
                    r = self._read()
                    if r.get("return") == sid:
                        return
            except (OSError, ValueError, socket.timeout):
                self.sock = None
                if time.time() > deadline:
                    raise TimeoutError(f"guest agent at {self.sock_path} did not answer")
                time.sleep(2)

    def _read(self):
        while b"\n" not in self.buf:
            d = self.sock.recv(65536)
            if not d:
                raise OSError("guest agent closed the connection")
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        line = line.lstrip(b"\xff").strip()
        return json.loads(line) if line else {}

    def call(self, execute, timeout=600, **arguments):
        if self.sock is None:
            self._connect(timeout)
        msg = {"execute": execute}
        if arguments:
            msg["arguments"] = arguments
        try:
            self.sock.sendall(json.dumps(msg).encode())
            r = self._read()
        except (OSError, socket.timeout):
            self.sock = None
            raise
        if "error" in r:
            raise RuntimeError(f"{execute}: {r['error']}")
        return r.get("return")

    def wait(self, timeout=600):
        self.sock = None
        self._connect(timeout)

    def push(self, local, remote, mode="0755"):
        """Copy a local file into the guest."""
        h = self.call("guest-file-open", path=remote, mode="w")
        with open(local, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                self.call("guest-file-write", handle=h, **{"buf-b64": base64.b64encode(chunk).decode()})
        self.call("guest-file-close", handle=h)
        self.sh(f"chmod {mode} {remote}", check=True)

    def sh(self, cmd, timeout=120, check=False):
        """Run cmd with /bin/sh in the guest. Returns (exit code, stdout+stderr)."""
        pid = self.call("guest-exec", path="/bin/sh", arg=["-c", cmd], **{"capture-output": True})["pid"]
        deadline = time.time() + timeout
        while True:
            st = self.call("guest-exec-status", pid=pid)
            if st.get("exited"):
                out = base64.b64decode(st.get("out-data", "")) + base64.b64decode(st.get("err-data", ""))
                code = st.get("exitcode", -1)
                if check and code != 0:
                    raise RuntimeError(f"{cmd!r} exited {code}: {out.decode(errors='replace')}")
                return code, out.decode(errors="replace")
            if time.time() > deadline:
                return -1, f"timed out after {timeout}s"
            time.sleep(0.3)


def start(router_disk, world_disk, updates=None):
    os.makedirs(STATE, exist_ok=True)
    start_vm("world", world_disk, "52:54:00:00:0f", 21000, 20000, 768,
             extra_disks=[updates] if updates else (), disk_size="2G")
    # The ISPs must be up before the router's first boot looks for a DHCP
    # server, as a modem would be.
    w = QGA("world")
    w.wait()
    deadline = time.time() + 600
    while w.sh("test -e /run/gn-world/ready")[0] != 0:
        if time.time() > deadline:
            raise TimeoutError("world VM did not finish setting up")
        time.sleep(2)
    start_vm("router", router_disk, "52:54:00:00:0a", 20000, 21000, 1024)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1] == "start":
        start(*sys.argv[2:])
    elif sys.argv[1] == "stop":
        stop_vm("router")
        stop_vm("world")
    elif sys.argv[1] == "push":
        QGA(sys.argv[2]).push(sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "exec":
        code, out = QGA(sys.argv[2]).sh(sys.argv[3], timeout=float(os.environ.get("GN_TIMEOUT", "300")))
        sys.stdout.write(out)
        sys.exit(code)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
