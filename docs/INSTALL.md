# Installing GateNova

## Requirements

- x86-64 with UEFI firmware. Secure Boot must be off (the image is not signed yet).
- 2 network ports (one WAN, one or more LAN). One port works in a VM for testing.
- 1 GiB RAM (2 GiB recommended); 8 GB disk or more (two 1.5 GiB system slots, the rest holds settings).

Legacy BIOS: the image is UEFI-only by default. Uncomment `BiosBootloader=grub` in `image/mkosi.conf` and add `grub-pc-bin` to its packages to build a hybrid image.

## Download

The [latest release](https://github.com/harryheros/gatenova/releases/latest) has the installation disc `gatenova-<version>.iso`, the disk image `gatenova-<version>.img.xz`, images for hypervisors (`.qcow2`, `.vmdk`, `.vhdx`), the update file `gatenova-<version>.update`, and `SHA256SUMS`. Check a download with `sha256sum -c SHA256SUMS --ignore-missing`. `SHA256SUMS` is signed by the GateNova release key, fingerprint `69BF FE22 EE4C D28A 1DC8  A243 C297 8FE3 0E17 614A`, which is in this repository as [`image/gatenova-release.gpg`](../image/gatenova-release.gpg): `gpg --import gatenova-release.gpg`, then `gpg --verify SHA256SUMS.gpg SHA256SUMS`. Each file is also signed with its build provenance: `gh attestation verify gatenova-<version>.img.xz -R harryheros/gatenova` shows it was built by the release workflow from the tagged commit.

## Install from the ISO

1. Start the machine or VM from `gatenova-<version>.iso` with UEFI (Secure Boot off). The boot menu defaults to **Install GateNova `<version>`** (showing `[ OK ]` startup progress before launching the guided installer) and also includes a **Live mode** entry to try GateNova in memory first. A machine started in legacy BIOS mode prints instructions on how to switch to UEFI.
2. On the 5-step guided installer welcome screen (shown on both the monitor and serial console), choose **Install** (or **Live**, **Shell**, **Reboot**, or **Power off**). Select an unmounted target disk of 8 GB or more (sizes are shown in GiB, as hypervisors and `lsblk` count them: a 12 GiB virtual disk shows as 12.0 GiB), review the partition layout, and confirm to write the image with live progress feedback.
3. Choose **Reboot** or **Power off**, and detach/eject the ISO (in a VM: set the CD drive to no media) or unplug the installation USB drive before booting from the installed disk. The first boot from disk creates the settings partition automatically.

For scripts: `novad install --disk /dev/sdX --yes` from the console's shell does the same without asking.

## Proxmox VE

Everything happens in the Proxmox web interface. Upload the ISO to a storage (**Datacenter › storage › ISO Images › Upload**), then **Create VM**:

| Wizard tab | Setting | Why |
| --- | --- | --- |
| OS | The GateNova ISO; type Linux | The installation disc |
| System | **OVMF (UEFI)**, an EFI disk, **Pre-Enroll keys** off; machine **q35**; **QEMU Agent** on | GateNova boots with UEFI, Secure Boot off. The agent lets Proxmox show GateNova's addresses, shut it down cleanly, and pause disk writes for a moment during backups; GateNova includes it |
| Disks | **VirtIO Block** (or SCSI with **VirtIO SCSI single**), 8 GiB or more, **IO thread** on, **Discard** on | Discard gives space GateNova frees back to thin storage (LVM-thin, ZFS, qcow2); it trims once a week. With SCSI, also turn on **SSD emulation** |
| CPU | Type **host**, 2 cores or more | Passes AES-NI through, which speeds up the web interface's HTTPS and encrypted DNS. In a cluster that migrates VMs between different CPUs, use **x86-64-v2-AES** instead |
| Memory | 2048 MiB, **Ballooning** off | A firewall should keep its memory; ballooning can take it back under load. 1024 MiB is the minimum |
| Network | **VirtIO**, **Firewall** off, **Multiqueue** = number of cores | The Proxmox firewall on GateNova's own ports only adds a bridge per port; multiqueue spreads packets over the cores |

After the wizard, add the LAN port under **Hardware › Add › Network Device** (same settings), and under **Options** turn on **Start at boot** with startup order 1, so the network comes up before the VMs that need it. Start the VM and follow [Install from the ISO](#install-from-the-iso) on its console. To give GateNova a physical port of its own, add it under **Hardware › Add › PCI Device** instead of a bridge (IOMMU on in the host). The WAN is the port where a DHCP server answers; otherwise use **Assign interfaces** on the console.

The same VM from the shell, with the `.qcow2` image instead of the ISO (Proxmox VE 7.2 or later):

```sh
VMID=200
qm create $VMID --name gatenova --ostype l26 --machine q35 --bios ovmf \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0 \
  --cpu host --cores 2 --memory 2048 --balloon 0 \
  --agent enabled=1,fstrim_cloned_disks=1 --tablet 0 --serial0 socket \
  --net0 virtio,bridge=vmbr0,firewall=0,queues=2 \
  --net1 virtio,bridge=vmbr1,firewall=0,queues=2 \
  --virtio0 local-lvm:0,import-from=$PWD/gatenova-<version>.qcow2,iothread=1,discard=on \
  --boot order=virtio0 --onboot 1 --startup order=1
qm start $VMID
```

The imported disk is 8 GiB; `qm disk resize $VMID virtio0 16G` before the first start makes it larger (the settings partition takes the free space). `qm terminal $VMID` opens the serial console.

The `.qcow2` also works for plain KVM/libvirt. For VMware use the `.vmdk`, for Hyper-V the `.vhdx` (Generation 2 VM, Secure Boot off); both can also start the ISO.

## Write the image to a disk

Write `gatenova-<version>.img.xz` to the internal disk with balenaEtcher or Rufus (both read the compressed file), or from a live USB system:

```sh
xz -dc gatenova-<version>.img.xz | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
```

Then boot from that disk. The image holds only the parts in use (under 1 GB unpacked). The first boot takes a little longer: it lays out the second system slot and the settings partition in the free space and detects the WAN port.

## Install from USB

1. Write the `.img.xz` to a USB stick and boot the machine from it. GateNova runs fully right away, so you can try it first.
2. On the console menu choose **Install to disk**, pick the disk, confirm.
3. Remove the USB stick when asked; the machine reboots from the internal disk.

## First setup

1. Connect a computer to a LAN port and open `https://192.168.1.1`. The certificate is self-signed; accept it once.
2. Create the admin account (username and password).
3. Choose how you connect (DHCP, PPPoE or static), confirm the LAN address, apply.

## Console menu

The console on the screen, serial port, and SSH displays a cyan-framed live status dashboard (auto-refreshing every 3 seconds with a responsive two-column interfaces and system telemetry layout on wide terminals: hostname, version, health badge, uptime, CPU/memory bars, online devices, connection count, WAN/LAN link status and throughput, management URL, and firewall/DNS summary) above the action menu: assign interfaces, set the LAN address, reset sign-in (removes every account and two-step setting), install to disk, reboot, power off, shell, factory reset, and log out when connected over SSH. Use arrow keys or numbers to choose, and press `?` or `F1` for built-in help.

## SSH

SSH access is off by default. Turn it on under **System › Administration › Admin access**, where you can also change the port or require public keys only.

- Reachable only from the allowed management networks (never from the internet) and only for administrator accounts.
- Connect with `ssh -t admin@192.168.1.1` (replacing `admin` and `192.168.1.1` with your username and GateNova's address, and adding `-p <port>` if you changed the port).
- Authenticate with your account password (and two-step verification code if enabled) or an SSH public key added under **Credentials & sessions**.
- Opens the console menu only; remote command execution, file transfer, and port forwarding are disabled.

## Updates

**System › Update & Power** checks the latest release on GitHub and installs it, only if its checksums are signed with the GateNova release key built into the image. Updates are downloaded into the spare system slot and take effect after a reboot. If the new version does not boot successfully three times, the previous version starts again. Settings are kept across updates and slot switches.

Without access to GitHub, or with a download tool of your choice: download `gatenova-<version>.update` and upload it under **Install from a file** on the same page. GateNova checks that it is signed by GateNova, that both files in it match their signed checksums, and that it is newer than the running version, then installs it the same way. The file is held on the settings partition until it is installed or removed.

**Update settings** on that page turn the daily online check off (GateNova then never contacts an update server) or point it at a mirror on your network: a directory with the release's `SHA256SUMS`, `SHA256SUMS.gpg`, `gatenova-<version>.root.raw.xz` and `gatenova-<version>.efi`, as they are.
