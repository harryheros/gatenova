#!/usr/bin/env python3
"""End-to-end test of the installation ISO in QEMU.

    sudo python3 test/qemu/iso.py gatenova-<version>.iso

Started with a legacy BIOS, the disc must say that GateNova needs UEFI.
Started with UEFI next to an empty disk, it must run GateNova from the
disc (settings in memory, no partitioning of anything), install it on the
disk with `novad install --disk /dev/vda --yes` (what the console menu's
"Install to disk" does after asking), and the disk must then start on its
own, without the disc, and lay itself out like a flashed image: the
version's system slot, an empty one for updates, the settings partition.
Without KVM it takes about ten minutes.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qvm  # noqa: E402

passed, failed = 0, []
work = tempfile.mkdtemp(prefix="gn-iso-")


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
        print(f"  PASS  {name}", flush=True)
    else:
        failed.append(name)
        print(f"  FAIL  {name}" + (f"\n        {detail.strip()[:2000]}" if detail else ""), flush=True)


def qemu(*args, timeout=None):
    cmd = ["qemu-system-x86_64", "-machine", "q35", "-m", "1536", "-smp", "2" if qvm.kvm() else "1",
           "-display", "none"] + (["-enable-kvm", "-cpu", "host"] if qvm.kvm() else []) + list(args)
    if timeout:
        return subprocess.run(cmd, timeout=timeout, check=False)
    return subprocess.Popen(cmd)


def serial(name):
    try:
        return open(os.path.join(work, name), errors="replace").read().replace("\r", "")
    except FileNotFoundError:
        return ""


def test_bios(iso):
    print("Legacy BIOS", flush=True)
    try:
        qemu("-serial", "file:" + os.path.join(work, "bios.log"), "-cdrom", iso, "-boot", "d", timeout=40)
    except subprocess.TimeoutExpired:
        pass
    out = serial("bios.log")
    check("legacy BIOS start says to use UEFI", "GateNova starts with UEFI only" in out and "OVMF" in out, out)


class VM:
    """The machine of the UEFI tests: an empty 10 GB disk, the disc when given."""

    def __init__(self):
        self.disk = os.path.join(work, "disk.qcow2")
        self.vars = os.path.join(work, "vars.fd")
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", self.disk, "10G"], check=True)
        shutil.copy(qvm.OVMF_VARS, self.vars)
        self.proc = None
        self.qga = None

    def start(self, iso=None, log="uefi.log"):
        sock = os.path.join(work, "qga.sock")
        if os.path.exists(sock):
            os.remove(sock)
        args = ["-drive", f"if=pflash,format=raw,readonly=on,file={qvm.OVMF_CODE}",
                "-drive", f"if=pflash,format=raw,file={self.vars}",
                "-drive", f"if=none,id=hd,format=qcow2,file={self.disk}", "-device", "virtio-blk-pci,drive=hd,bootindex=1",
                "-serial", "file:" + os.path.join(work, log),
                "-chardev", f"socket,id=qga,path={sock},server=on,wait=off",
                "-device", "virtio-serial", "-device", "virtserialport,chardev=qga,name=org.qemu.guest_agent.0",
                "-nic", "user,model=virtio-net-pci", "-nic", "user,model=virtio-net-pci"]
        if iso:
            args += ["-drive", f"if=none,id=cd,media=cdrom,readonly=on,file={os.path.abspath(iso)}",
                     "-device", "ide-cd,drive=cd,bootindex=0"]
        self.proc = qemu(*args)
        self.qga = qvm.QGA.__new__(qvm.QGA)
        self.qga.sock_path, self.qga.sock, self.qga.buf = sock, None, b""
        deadline = time.time() + 900
        state = ""
        while time.time() < deadline:
            try:
                _, state = self.sh("systemctl is-system-running --wait", timeout=600)
                break
            except (OSError, TimeoutError, RuntimeError):
                time.sleep(5)
        return state.strip()

    def sh(self, cmd, timeout=120):
        code, out = self.qga.sh(cmd, timeout=timeout)
        return code, out.decode(errors="replace") if isinstance(out, bytes) else out

    def stop(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()
            self.proc = None


def test_uefi(iso):
    vm = VM()
    try:
        print("Live system from the disc", flush=True)
        state = vm.start(iso, "live.log")
        _, failed_units = vm.sh("systemctl --failed --no-legend --plain")
        check("disc starts GateNova with UEFI", state == "running", state + "\n" + failed_units + serial("live.log")[-1500:])
        _, out = vm.sh("findmnt -no SOURCE,FSTYPE /; findmnt -no FSTYPE /run/gn-media; findmnt -no FSTYPE /persist")
        lines = out.split("\n")
        check("system runs from the file on the disc", len(lines) > 2 and lines[0].startswith("/dev/loop") and "erofs" in lines[0] and lines[1] == "iso9660", out)
        check("settings are kept in memory", len(lines) > 2 and lines[2] == "tmpfs", out)
        _, out = vm.sh("systemctl show -p ConditionResult --value systemd-repart.service; lsblk -no NAME /dev/vda")
        check("nothing is partitioned while running from the disc", out.split() == ["no", "vda"], out)
        _, out = vm.sh("systemctl is-active gatenova-agent gatenova-api")
        check("router and web interface run from the disc", out.split() == ["active", "active"], out)

        print("Install", flush=True)
        code, out = vm.sh("novad install --disk /dev/vda --yes >/dev/null 2>/run/install.log; echo $?; tail -3 /run/install.log", timeout=900)
        check("installs to the disk", out.startswith("0"), out)
        _, out = vm.sh("lsblk -lno PARTLABEL,SIZE /dev/vda | sed 1d")
        ver = vm.sh(". /usr/lib/os-release; echo $IMAGE_VERSION")[1].strip()
        check("disk holds the boot partition and two system slots",
              out.split() == ["esp", "512M", f"gatenova_{ver}", "1.5G", "_empty", "1.5G"], out)
    finally:
        vm.stop()

    try:
        print("First boot from the disk", flush=True)
        state = vm.start(None, "disk.log")
        _, failed_units = vm.sh("systemctl --failed --no-legend --plain")
        check("installed system starts without the disc", state == "running", state + "\n" + failed_units)
        _, out = vm.sh("findmnt -no SOURCE /; findmnt -no SOURCE,FSTYPE /persist; grep -c gatenova.live /proc/cmdline")
        check("runs from the disk's system slot", out.startswith("/dev/vda2"), out)
        check("settings partition made on first boot", "/dev/vda4 ext4" in out, out)
        _, out = vm.sh("bootctl list --no-pager 2>/dev/null | grep 'id:' | head -1")
        check("boot menu entry is the version's own", f"gatenova_{ver}.efi" in out, out)
    finally:
        vm.stop()


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    iso = sys.argv[1]
    try:
        test_bios(iso)
        test_uefi(iso)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{passed} passed, {len(failed)} failed")
    for f in failed:
        print("  failed:", f)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
