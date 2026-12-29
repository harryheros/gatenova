# Architecture

## Processes

```
browser ──HTTPS──▶ novad api (user gatenova) ──unix socket──▶ novad agent (root)
                    serves UI, sign-in,                          owns config, renders,
                    allow-listed relay                           applies, monitors
                           ▲                                            │
ssh client ─SSH─▶ novad ssh (root)                     nftables · ip rules · systemd-networkd
                   auth via api, console menu          dnsnova · dnsmasq (DHCP) · pppd · tc
```

- **agent** owns configuration and network state. It accepts structured JSON requests on `/run/gatenova/agent.sock` (mode 0660, group `gatenova`) and never runs arbitrary commands supplied by a caller. Diagnostics run fixed programs with validated arguments.
- **api** runs as an unprivileged user under a strict systemd sandbox. It serves the embedded UI, handles sign-in and SSH authentication, and forwards an allow-list of endpoints. Hooks used by pppd and dnsmasq are not reachable from the browser.
- **console** is the live telemetry dashboard and action menu on tty1, the serial port, and SSH; it talks to the agent like the UI does, and launches the guided disk installer when booted with `gatenova.installer`.
- **dnsnova** (`gatenova-dnsnova.service`) runs as an unprivileged `dnsnova` user under a strict systemd sandbox with only `CAP_NET_BIND_SERVICE`, listening explicitly on loopback, LAN, live IPv6 link-local, WireGuard, and LAN HA virtual IP addresses on port 53 (never WAN). It handles local host resolution (`/run/gatenova/hosts`), upstream forwarding (plain, DoT, DoH, DoQ), built-in recursive resolution with DNSSEC, conditional forwarding, per-network filtering, and RAM-only per-client statistics, exposing a private Unix control socket (`/run/dnsnova/control.sock`) to the agent. `dnsmasq` runs with `port=0` as a pure DHCP server/relay.
- **ssh** is optional and off by default; when enabled, it authenticates through `novad api` over a private socket and launches the console menu in a PTY for administrator accounts only.

## Configuration

`/var/lib/gatenova/config.json` is the running configuration and the only state that matters. The candidate (pending edits) is stored next to it. It has an ID that changes with every edit (`draft_id` in `/v1/state`); a request that carries it in `X-GateNova-Version` is answered 409, and changes nothing, when the candidate is no longer the one it was made from. Confirming and reverting carry the ID of the change that waits. Requests without the header are not checked. The console menu starts from the running configuration and applies in one step, whatever the candidate is. Every applied change is snapshotted in `history/` (last 50). The snapshots are what counts: if the index that lists them is damaged or behind, the list is made from the snapshots again, and a snapshot is removed only once the index no longer lists it.

Apply flow:

1. Validate the candidate (every field; errors carry a path so the UI can mark the field).
2. Render all outputs (`internal/gen`, pure functions) and diff them against what is live, per component.
3. Load the firewall first, in one atomic transaction together with the country and threat lists on disk (if that is refused, the rules without the lists, and the page says so), then interfaces, PPPoE sessions, DHCP/DNS, QoS and routing rules — only components whose output changed.
4. If the change could cut off the administrator (`internal/config/confirm.go` decides, setting by setting), hold it: the previous config is restored automatically unless confirmed within the rollback window. Rolled-back changes stay in the candidate so they can be fixed.
5. On success, persist and add to history. If the new configuration cannot be written to disk, the saved one is loaded back right away, so what runs is always what a restart would bring back. A failed history entry is reported but does not fail the change.
6. If going back to the saved configuration fails too (or the firewall did not load at boot), GateNova is *degraded*: the UI shows the reason and a button that loads every part of the saved configuration again, and the reply to the change says that going back failed.

A part that fails without taking the network down, such as traffic shaping, does not undo the change; the UI names it until it is in place. A service that is turned off must have stopped, or the change is undone.

Generated files live under `/run` and are rebuilt from `config.json` at every boot, before any interface comes up. If the ruleset fails to load at boot, a lockdown ruleset (LAN can reach the UI, nothing else passes) is loaded instead.

## Forwarding path

- One nftables table, `inet gatenova`. Rules are evaluated per ingress interface, first match wins; the default is drop. Every user rule, port forward, built-in protection rule, WAN guard, and default-drop policy maintains native packet and byte hit counters (`/v1/firewall/stats`, reset in place without dropping connections via `/v1/firewall/stats/reset`). Built-in drop logging is rate-limited (`20/second burst 40`) on separate log rules ahead of unconditional drops and streams to `/v1/firewall/log`.
- **Device quarantine & active connection kill**: quarantined MAC addresses are dropped at the top of `chain forward` (ahead of flowtable offload and `ct state established`) so active sessions stop immediately while management access on `chain input` remains reachable. Administrators can also drop individual tracked sessions or all flows for an IP via `POST /v1/diag/states/kill` (`conntrack -D`), which is invoked automatically when blocking an IP or quarantining a device.
- **Pausing a device's internet**: the device's MAC address goes into `paused_macs`, a set with per-element timeouts, so the kernel ends a timed pause on time by itself. The set is checked in `chain forward` after `ct state established` (new connections only, so no other traffic pays for it) and only towards a WAN or the VPN gateway; local traffic carries on. The device's open internet connections are closed by their exact addresses and ports. A pause is runtime state, not configuration: it needs no apply, is kept in `/var/lib/gatenova/paused.json` across restarts and ruleset reloads, and is not synced to a High Availability peer.
- **Wake-on-LAN**: novad sends the magic packet (six 0xff bytes, then the MAC address sixteen times) as UDP to the LAN's broadcast address, port 9, three times, from a socket bound to that LAN's interface. It goes out on the network the device was last seen on, or the one asked for; nothing is kept, and whether the device woke cannot be told.
- **Device makers**: the maker shown for a device comes from the full IEEE registry of MAC address prefixes (24, 28 and 36 bits), built into novad (`internal/oui`). Nothing is looked up online. `make oui` updates it.
- **New devices**: every MAC address GateNova has seen is kept in `/var/lib/gatenova/known-devices.json` (at most 5,000, oldest dropped first), with when it was first seen. Every 30 seconds, and at once on a new DHCP lease, the devices from leases, fixed addresses and the neighbor table are compared with it; only addresses never seen are announced. A private (locally administered) address under the same name on the same network as a known device is taken as that device. In a High Availability pair only the active node announces.
- **Threat IP intelligence feeds**: when enabled, `threat_v4` and `threat_v6` interval sets are populated atomically from HTTPS feeds (Spamhaus DROP, CINS Army, and custom HTTPS lists) with strict rejection of private, loopback, multicast, and overly broad prefixes, cached on `/var/lib/gatenova/`, and enforced in both `wan_guard` (inbound) and `forward` (outbound) with optional allowlist overrides.
- **Country blocking**: `country_v4` and `country_v6` interval sets hold the address blocks registered in the chosen countries, from IPNova's lists (`internal/countries`), which hold the five registries' data and nothing else (lists from before IPNova 4.3.0 are refused). Every image carries all countries' lists as of its build (`/usr/share/gatenova/countries.txt.gz`); with updates on, newer lists of the chosen countries are fetched once a day, checked against IPNova's `SHA256SUMS`, its Ed25519 signature (`SHA256SUMS.sig`, verified with the public keys in `internal/countries/keys`) and `meta.json`, and a large list that shrinks by half is refused. The image build checks the same signature, so no copy of the data branch, CDN or mirror, can change the lists unnoticed. `wan_guard` drops new connections from the listed countries, or from all others in allow-only mode (private and link-local sources excepted); `forward` can also stop LAN devices reaching them. The firewall log can show where public addresses are registered (`GET /v1/firewall/log?countries=1`): novad indexes every country's ranges from the built-in lists the first time it is asked, about 3 MiB kept in memory, and looks nothing up online.
- **DNS filtering**: DNSNova answers blocked names (including CNAME-cloaked domains and per-LAN policy overrides) according to its compiled blocklists. The built-in lists are ShieldNova's, each tried at jsDelivr and then GitHub; custom HTTPS lists may be hosts files, Adblock rules or plain domains. Lists are fetched daily, cached on `/var/lib/gatenova/dns-lists.json` so a failed download keeps blocking what it held, and materialized into per-source files under `/run/gatenova/lists/` (enforcing a shared 500,000-rule cap) for DNSNova to load.
- **Scheduled rules**: a rule with a schedule matches only while its own set (`sched_N`) holds the rule's interface. The agent fills and empties the sets on the minute in GateNova's time zone, so days and daylight saving time are worked out in Go rather than with nftables `meta hour`/`meta day`, which compare against UTC and the kernel's time zone. When a rule starts blocking, or a pass rule ends, the agent asks the rule match tester about every open connection that entered on that interface and closes, by its exact addresses and ports (`conntrack -D`), those that rule now decides against; the firewall itself only judges new connections.
- **Firewall rule match tester**: `POST /v1/firewall/test` (`internal/gen/match.go`) mirrors the exact evaluation order of `RenderNft` (WAN guard → port forwards / essential & management rules → ordered user rules → zone policy → default deny) without touching the kernel.
- **IPTV**: the provider's TV VLAN on the line's port (`<port>.<vlan>`) and the set-top box's port are joined in `iptv0`, a bridge without an address, STP or IGMP snooping; GateNova's firewall and NAT never handle that traffic. A Linux bridge also hands its host a copy of every broadcast and multicast frame, the TV streams included; `table bridge gatenova` drops those on arrival from the two ports, before the IP stack and connection tracking. The VLAN rides on whatever unit the port already has (the untagged line itself, the carrier unit of a tagged line, or a bare one while the line is disabled). Disconnecting an untagged DHCP or static line takes its port down, and the TV VLAN with it; the web interface says so first.
- A flowtable offloads established TCP/UDP flows on the physical NICs; the kernel discovers paths through bridges, VLANs and PPPoE.
- IPv4 NAT is masquerade on WAN interfaces. Port forwards are DNAT plus an automatic filter rule; NAT loopback is optional per forward.
- PPPoE: MSS clamping on the PPP interface; RPS spreads receive work over all CPUs because most NICs cannot hash PPPoE frames into multiple queues.
- WAN guard: before port forwards and user rules, new connections arriving on a WAN are dropped when their source is a local network (spoofed), a reserved range (0/8, 127/8, multicast, 240/4, IPv6 loopback, mapped and multicast), or — unless the line allows it — a private, shared (100.64/10), or link-local range or IPv6 ULA. The networks the WANs themselves are on are exempt; the agent keeps them in the `wan_nets4`/`wan_nets6` sets as addresses change. Packets with IP options are dropped too, except IGMP.

## Multi-WAN

Each WAN *n* has routing table `100+n` and firewall mark *n*:

```
50     lookup main suppress_prefixlength 0    connected routes win
100+n  fwmark n lookup 100+n                  per-WAN tables
150    fwmark 0x40/0xff lookup 150            WireGuard gateway PBR table
40000  lookup <best healthy WAN>              GateNova's own traffic
```

Each priority holds exactly one rule: the agent clears a priority before writing it, so rules left by an earlier run never decide the route.

A line with a VLAN tag runs on its VLAN device (`<port>.<tag>`, PPPoE included); the port then carries only tags. A PPPoE line keeps its tag under `pppoe.vlan`, where versions before 1.3.0 read it after going back from the boot menu; DHCP and static lines use `vlan`.

New outbound connections from a LAN get a connection mark from the `wan_pick` map (`numgen random mod 100`), or from `chain policy_routes` when a policy route matches (targeting a WAN or the WireGuard tunnel `wg0` with table `150` and automatic masquerade NAT). Failover gives all 100 buckets to the healthiest highest-priority line; balance splits them by weight. Connections keep their mark, so replies — including for port forwards arriving on a secondary WAN — leave through the line they came in on. Health checks ping each WAN's monitor hosts with that WAN's mark; when a line goes down or up only the map is rewritten, existing connections are untouched. A line can be disconnected by hand (`POST /v1/wans/{id}/disconnect`, then `connect`, or `reconnect` to redial PPPoE or renew DHCP): it counts as down at once (the map and GateNova's own route are rewritten before the line goes down), its connections (by their WAN mark) are closed so devices move to the other lines without waiting, it is not probed, and its time down is not an outage. This is not a setting; an apply keeps it down, a restart brings it back. The same probes are summed into line quality history (`wan-quality.json`: 5-minute steps for a day, hours for a week); probes sent while a line is down count as downtime, not loss. IPv6 uses the highest-priority WAN with IPv6 enabled.

## High Availability

When High Availability is enabled, two GateNova nodes form an Active/Standby pair:

- **VRRP failover**: `gatenova-ha.service` runs `keepalived` in unicast mode over the chosen sync LAN using `/run/gatenova/keepalived.conf`, managing floating LAN and static WAN virtual IPs. VRRP is accepted only from the peer's address on the sync LAN; there is no VRRP password, since VRRP v2 sends it in clear text. State transitions invoke `/usr/lib/gatenova/ha-event` (`novad hook ha <state>`), updating live status and event logs.
- **DHCP follows the MASTER**: DHCP hands out each LAN's virtual IP as gateway and DNS server, and only the MASTER serves or relays DHCP (the agent rewrites the DHCP settings and restarts dnsmasq on every VRRP transition), so the two nodes never lease the same addresses and clients keep working after a takeover. The peer address and virtual IPs may not be in a DHCP range or static lease.
- **Hand-over**: *Hand over to peer* stops VRRP on the MASTER, so the peer takes the virtual IPs whatever the preempt setting; the node stays paused, also across settings changes, until *Resume*.
- **Encrypted config sync**: each node runs a sync HTTP listener bound to its sync-LAN IP (`ha.sync_port`, default `9443`), reachable only from the peer. Heartbeats and full configuration pushes are encrypted with AES-256-GCM, with the key derived from `ha.shared_secret` by PBKDF2-SHA256 (600,000 iterations). An envelope is accepted once, within ±90 s of its timestamp. Confirmed changes on the Primary push automatically to the Standby, which keeps its own hostname, HA role/priority/peer IP, node-local interface addresses on matching subnets, and its own ports (WAN, LAN and the set-top box's) before validating and applying atomically. If a LAN or a static WAN of the Primary has no address of its own on the Standby, the Standby refuses the whole push and names the networks. A Primary sends its configuration only to a Standby that makes this check (1.4.1 and later). The Standby's web interface says that changes made there are replaced at the next sync.

## Disk layout

| Partition | Content |
|---|---|
| ESP (512 MiB) | systemd-boot and one unified kernel image per system version |
| root A / root B (1.5 GiB each) | read-only erofs system images, labeled `gatenova_<version>` |
| gn-persist | ext4, created on first boot from the free space; holds `/var/lib/gatenova` and `/var/lib/gatenova-api` |

The disk image carries only the ESP and slot A, sized to its contents. On first boot `systemd-repart` grows slot A to 1.5 GiB, adds slot B (empty, labeled `_empty`) and the settings partition (`/usr/lib/repart.d`); the installer writes the same layout.

The installation ISO (`image/iso/mkiso.sh`) holds slot A's image as a file, `gatenova/root.erofs`, and the ESP's files, `gatenova/esp/`. Its El Torito UEFI FAT image (`GNBOOT`) runs `systemd-boot` with two entries: `install.conf` (default, passing `gatenova.live gatenova.installer` to open the guided disk installer) and `live.conf` (`gatenova.live` only, to try GateNova directly in RAM). Both the installed UKI and ISO entries pass `systemd.show_status=true` so `[ OK ]` boot progress is visible on screen and serial. The initrd mounts the disc and system file (`rd.systemd.mount-extra`, attaching a loop device) as root by filesystem UUID. Running live, `systemd-repart` is skipped and settings stay in RAM; the guided installer builds the ESP from the files and copies the system file into slot A. A legacy BIOS boot entry only prints how to switch to UEFI. The initrd holds only what finds and mounts the system: mkosi's default modules and the disk controllers; every other driver loads from the system.

`/var` is a RAM disk; an uploaded update file waits in `/var/lib/gatenova/update` on the settings partition. Each version has its own unified kernel image, `/EFI/Linux/gatenova_<version>.efi`, which names its root partition by label, so a fallback boot also falls back to the matching system. `systemd-sysupdate` (from Debian's `systemd-container`) downloads new versions from the release's `SHA256SUMS`, writes the root image into the empty or older slot, and installs the matching kernel image with boot counting. A new version counts as good once the agent, the web interface and local DNS are up (`gatenova-boot-check.service`); after three starts that do not get there, systemd-boot goes back to the previous version.

An uploaded `gatenova-<version>.update` is a tar of the same two files with their own `SHA256SUMS` and signature. The agent unpacks it as it arrives (only those four names), checks the signature against the image's release key with `gpg`, the checksums, and that the version is newer, then runs `systemd-sysupdate` with definitions that read the uploaded directory instead of the URL. A mirror is set by copies of the image's definitions in `/run/sysupdate.d` with another URL.

## Security defaults

- No inbound access from WAN; the web UI is only reachable from allowed LANs and always from the first LAN (anti-lockout). Spoofed, reserved and private sources are dropped on WANs (see the WAN guard).
- No default password. The first-run password can be set exactly once; later changes need the current password.
- PBKDF2-SHA256 (600k iterations). Lockout after 5 failures per client (IPv6 clients grouped by /64), a system-wide pause after 30 failures a minute, and at most two password checks running at once so sign-in floods cannot starve the CPU. Sessions end on password change or console reset.
- DNS rebinding protection for the web UI: requests must address GateNova by IP, by its own name, or by a SAN on an installed custom/ACME TLS certificate.
- The API relays only an allow-list of agent endpoints, and only canonical, unescaped paths.
- `SameSite=Strict`, HTTP-only, Secure cookies; a custom request header on every change; strict CSP; no third-party assets.
- DNS rebinding protection and private-mode client access lists in DNSNova (`[access] allow` covers LANs, live LAN IPv6 prefixes, enabled static route destinations, WireGuard tunnel and site peer networks); LLMNR and mDNS off.
- Audit log (`/var/lib/gatenova-api/audit.jsonl`) that no API edits or deletes, keeping the last 2,000 entries; every entry also goes to the journal, so remote syslog keeps a copy of all of them, and a failure to write the file is shown above the log; admin actions—including clearing operational log views (`/v1/events/clear`, `/v1/firewall/log/clear`), resetting firewall counters (`/v1/firewall/stats/reset`), and clearing failed service alerts (`/v1/system/reset-failed`)—are recorded.
- DNS runs in its own sandboxed unprivileged service (`gatenova-dnsnova.service`, user `dnsnova`, `CAP_NET_BIND_SERVICE` only). Generated config (`/run/gatenova/dnsnova.toml`, mode 0640, group `dnsnova`) is validated with `dnsnova -t` before reloading via `SIGHUP` and verified against a per-revision local record; encrypted upstream mode falls back to ISP DNS only when explicitly allowed.
- SSH is optional and off by default. novad ssh (root) serves only the console menu, to admin accounts; every sign-in (password, two-step code or public key) is decided by the web interface's process over a private socket, so lockouts and alerts are shared. No commands, file transfer or forwarding.
