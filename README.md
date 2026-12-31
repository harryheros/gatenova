# GateNova

> A modern firewall and network operating system for x86 machines and virtual machines, managed from the browser.

[![Version](https://img.shields.io/badge/version-v2.0.1-blue.svg)](https://github.com/harryheros/gatenova/releases)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](#license)
[![Platform](https://img.shields.io/badge/platform-x86--64%20UEFI-lightgrey.svg)](#install)
[![CI](https://github.com/harryheros/gatenova/actions/workflows/ci.yml/badge.svg)](https://github.com/harryheros/gatenova/actions/workflows/ci.yml)

[Install](#install) · [Features](#features) · [How it works](#how-it-works) · [Testing](#testing) · [Build](#build) · [Roadmap](./docs/ROADMAP.md) · [Changelog](./CHANGELOG.md) · [License](#license)

GateNova turns an x86 machine with two or more network ports, or a virtual machine, into a modern firewall and security gateway for offices and homes. It is a read-only system image built from Debian packages, with two system slots for updates. The whole configuration is one file: every change is validated, shown as a pending change, applied as a whole, and rolled back automatically if it would cut you off from the gateway.

<img src="docs/dashboard.png" alt="The GateNova dashboard" width="72%"> <img src="docs/phone.png" alt="The dashboard on a phone" width="24%">

## Install

You need an x86-64 machine with UEFI firmware (Secure Boot off), two network ports, 1 GiB of RAM and an 8 GB disk. Each release has:

| File | For |
|---|---|
| `gatenova-<version>.iso` | Installing from a disc or a VM's CD drive |
| `gatenova-<version>.img.xz` | A disk or USB stick (balenaEtcher, Rufus, `dd`) |
| `gatenova-<version>.qcow2` | Proxmox VE and other KVM hosts |
| `gatenova-<version>.vmdk` | VMware |
| `gatenova-<version>.vhdx` | Hyper-V (generation 2) |
| `gatenova-<version>.update` | Updating from a file |
| `SHA256SUMS` | Checking the downloads |

On first boot GateNova creates its settings partition from the free disk space, makes the port where a DHCP server answers the WAN, and bridges the remaining ports into the LAN at `192.168.1.1`. From a computer on the LAN, open `https://192.168.1.1`, create the admin account, and choose how you connect to the internet. There is no default password, and nothing is reachable from the internet until you open it.

[docs/INSTALL.md](docs/INSTALL.md) covers every way to install, the recommended Proxmox VM settings, the console menu, and updates.

## Features

| Area | What you get |
|---|---|
| WAN | DHCP, PPPoE or static, tagged or not; IPv6 prefix delegation |
| Multi-WAN | Failover or weighted balancing; 7 days of line quality |
| Networks | LANs and VLANs with trusted, IoT, guest or custom access |
| IPTV | Provider's TV VLAN bridged to a port for the set-top box |
| Firewall | Rules, schedules, threat feeds, country blocking, quarantine |
| Port forwarding | Presets, NAT loopback; UPnP and NAT-PMP per network |
| DHCP and DNS | Fixed IPs, relay, recursive/DoT/DoH/DoQ, per-LAN filter |
| Devices | Usage, DNS activity, custom labels, pause, Wake-on-LAN |
| WireGuard | Phones by QR code, site-to-site, VPN policy gateway |
| Routing | Policy routes (WAN/VPN, kill switch), static routes, DDNS |
| High Availability | Active/Standby VRRP virtual IPs, hand-over, config sync |
| QoS | CAKE traffic shaping for upload and download |
| Monitoring | Command Center, protection settings, health, usage, metrics |
| Alerts | Email and webhooks for outages and sign-ins; remote syslog |
| Diagnostics | Ping, traceroute, `.pcap` capture, kill states, neighbors |
| Administration | Accounts, 2FA, SSH, custom/ACME TLS certs, API tokens |
| System | A/B updates, 5-step ISO installer, encrypted `.gnbackup` |

Built-in DNS is powered by sandboxed [DNSNova](https://github.com/harryheros/dnsnova) alongside pure-DHCP `dnsmasq`, supporting direct recursive resolution with DNSSEC, DNS over TLS/HTTPS/QUIC, conditional forwarding, per-network filtering and local isolation, CNAME blocking, and in-memory per-device DNS activity. Dynamic DNS also supports dynv6, No-IP and any provider with an update URL. Webhooks can be plain JSON or formatted for Discord, Slack or ntfy.

## How it works

- **One configuration file.** `config.json` holds the whole gateway. The stateful firewall engine, network interfaces, DHCP/DNS, PPPoE, WireGuard, UPnP, and High Availability VRRP are generated from it and reloaded only where their output changed.
- **Changes you cannot lock yourself out with.** Edits stay pending until you apply them. A change that could cut off the web interface is undone after 60 seconds unless you confirm it, and the last 50 versions can be restored.
- **Separated privileges.** The web interface runs as an unprivileged user and passes an allow-list of requests to the agent, the only process running as root. SSH is off unless you turn it on; it opens the console menu for admin accounts only, from the LANs you choose.
- **Post-quantum key exchange.** The web interface and SSH agree on keys with ML-KEM-768 and X25519 together, as current browsers and OpenSSH 10 do by default, so a session recorded today stays private against a future quantum computer. Each WireGuard device also gets its own preshared key, WireGuard's post-quantum layer.
- **Updates in a spare slot.** The system is a read-only image. An update, downloaded or uploaded as a file, is written to the spare slot and starts at the next reboot; if it fails to boot three times, the previous version starts again. Only updates signed with the GateNova release key are installed. Settings live on their own partition and are kept.
- **A fast path for established connections.** Connections that pass the firewall move to kernel fast-path acceleration while still counting in per-device usage.

Processes, the apply sequence, multi-WAN routing, disk layout and security defaults: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Testing

| Part | How it is tested |
|---|---|
| Configuration and apply | Go unit tests, including rollback and history |
| Firewall ruleset | Loaded into the kernel in a network namespace |
| Forwarding and isolation | `test/netns-e2e.sh`: 81 checks in namespaces |
| Network interfaces | `test/networkd-check.sh`: 19 checks with systemd-networkd |
| The disk image | `test/qemu/run.py`: 65 checks in QEMU |
| The installation disc | `test/qemu/iso.py`: 12 checks of the ISO |
| Web interface | Type-checked, and driven against a simulated system |

The QEMU test boots the image next to a second virtual machine that plays a PPPoE ISP, a DHCP ISP, LAN and guest clients, a phone and a branch office. It checks the first boot, PPPoE, failover between the two lines, the guest VLAN and its isolation, WireGuard to the phone and to the branch office, UPnP, syslog, webhooks, flow offload, SSH, settings across a reboot, a signed A/B update to a newer version, an update uploaded as a file, the return to that version by itself when the next one cannot start, and a shutdown asked for by the hypervisor. The ISO test starts the disc with a legacy BIOS and with UEFI, runs GateNova from it, installs it on an empty disk and starts the installed system.

## Build

Go 1.27 or later (go.mod names the exact version; with `GOTOOLCHAIN=auto` an older go command downloads it) and Node 20.19+ or 22.12+. The disk image also needs [mkosi](https://github.com/systemd/mkosi) v25 or later, root, and the Debian mirrors.

```sh
make check            # vet, unit tests, UI type check, UI build
make novad            # build/novad with the UI embedded
make dev              # dry-run agent and UI at http://127.0.0.1:8080
make demo             # static UI with simulated data (web/dist-demo)
sudo test/netns-e2e.sh build/novad
sudo test/networkd-check.sh build/novad
sudo make image iso VERSION=2.0.1
make vm-images release-assets VERSION=2.0.1
```

`make image` points updates at this repository's latest release; set `GN_UPDATE_URL` to use another server. [test/qemu/run.py](test/qemu/run.py) explains how to run the QEMU test.

```
cmd/novad/         one binary: boot, boot-check, agent, api, console, ssh, install, hook, render, dev
internal/config/   configuration model, validation, readable diffs
internal/gen/      configuration to nftables, networkd, dnsnova, dnsmasq, pppd, WireGuard, UPnP
internal/agent/    privileged daemon: apply, confirm, rollback, multi-WAN, statistics
internal/api/      unprivileged web server: sign-in, sessions, relay to the agent
internal/console/  console menu and disk installer
web/               Svelte web interface
image/             mkosi image definition, systemd units, update transfers
test/              end-to-end tests in namespaces and in QEMU
```

## License

[GNU Affero General Public License v3.0](./LICENSE): free for any use, including commercial. If you modify GateNova and offer it to others, over a network or in a device, you must make your modified source available to them. For other terms, such as closed-source products built on GateNova, see [COMMERCIAL.md](./COMMERCIAL.md) or ask at [novaod.com/licensing](https://novaod.com/licensing). Contributions are welcome under the [contributor license agreement](./CONTRIBUTING.md). The disk image contains Debian packages under their own licenses: [docs/SOURCES.md](docs/SOURCES.md). The country lists behind country blocking and the log's countries (IPNova) and the DNS filter's built-in lists (ShieldNova) are data under CC BY-NC-SA 4.0: free for personal use, while business use needs a license ([THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)). The GateNova name and logo are not licensed under the AGPL: [assets/brand/README.md](assets/brand/README.md).

Part of the [Nova family](https://github.com/harryheros).
