# GateNova Changelog

## 2.0.1 (2026-12-31)

Fixes only, the kill switch of policy routes first: if you use one, update soon. The settings file is that of 2.0.0, so going back from the boot menu keeps every setting. With High Availability, update the standby node first; `2.0.0` and `2.0.1` sync with each other meanwhile.

- **Fixed: kill switch**: a policy route set to drop traffic when its gateway is down let traffic out on another line until the failure was noticed, for connections that were already open, when only the gateway's route was missing, and always when the gateway was switched off. All of these are closed. Connections that are open on another line when such a route is added are ended, so that devices open them again on the right one. As before, policy routes are for IPv4: on a network with IPv6, a device's IPv6 traffic is not held back.
- **Fixed: High Availability**: after changes in quick succession, an older configuration that arrived late could replace the newer one on the standby until the next heartbeat, up to 20 seconds later. Changes are now sent one after the other, and the standby refuses a configuration older than one it has received. This needs `2.0.1` on both nodes.
- **Fixed: shutdown by a hypervisor**: with the guest agent switched on in the virtual machine's settings, a request to shut down failed. The host waited until its time limit (three minutes on Proxmox VE) and then cut the power, also when the host itself restarted. GateNova now powers off within seconds.
- **Tests**: the kill switch is tested with real traffic while its route, its line and its settings are taken away.

## 2.0.0 (2026-12-29)

DNS is now served by a sandboxed DNSNova v2.5.0 core with built-in recursive resolution, DNS over QUIC, conditional forwarding, per-network policies, and per-device DNS activity, while keeping `config.json` at `SchemaVersion = 1` so rolling back to 1.4.1 from the boot menu preserves all prior settings. With High Availability, update the standby node first: mixed `2.0.0` / `1.4.1` pairs pause sync cleanly until both nodes match.

- **Sandboxed DNSNova core**: `gatenova-dnsnova.service` runs as an unprivileged `dnsnova` user listening explicitly on LAN, live IPv6 link-local, WireGuard, and HA virtual IP addresses (never WAN), while `dnsmasq` runs as pure DHCP (`port=0`). Active DHCP leases, static reservations, and host overrides sync atomically to `/run/gatenova/hosts` with canonical PTR grouping. Every DNS reload validates with `dnsnova -t` and verifies a per-revision local record before succeeding, with symmetric rollback on failure.
- **Boot verification**: `gatenova-boot-check.service` (`novad boot-check`) verifies direct UDP and TCP local DNS resolution on the management LAN before a new version counts as good; if that fails on three starts, the previous version starts again.
- **Built-in recursive DNS & DoQ**: resolve directly from root servers with local DNSSEC validation and optional QNAME minimisation and upstream fallback, or use DNS over QUIC (`quic://`) alongside DoT and DoH. In forwarding mode, DNSSEC validation depends on your DNS provider; local DNSSEC validation on GateNova requires enabling the built-in recursive resolver (any previously enabled `dns.dnssec` setting is preserved in `config.json` and shown with a notice on the DNS page).
- **Conditional forwarding & per-network DNS policies**: forward private internal or reverse zones to designated servers with strict anti-loop checks (including IPv4-mapped IPv6), and configure per-LAN/VLAN filtering, custom allow/block rules, and guest local-name isolation.
- **DNS diagnostics & privacy controls**: CNAME-cloaked tracker blocking, interactive filter rule lookup (`POST /api/v1/dns/filter/why`), informational Newly Observed Domains (`First seen`), and an admin-only, RAM-only temporary query log that writes an fsynced Audit Log entry before capture begins.
- **Mixed-version HA protection**: `2.0.0` Primary and Standby nodes detect `2.0.0` / `1.4.1` version mismatches, refuse mixed-version sync, and display a `Sync paused` status notice until both nodes run `2.0.0` (the `1.4.1` node reports sync failure/out-of-sync while paused).
- **Devices & DNS activity**: assign custom display names, categories, and notes per device (stored in `config.json` without reloading DNS or publishing DNS records). The device modal now offers `Overview`, `DNS` (`DNS activity`), and `Connections` tabs with strictly RAM-only counts and blocked domains protected by a lease-reassignment, ARP-conflict, and resolver-restart attribution gate.
- **Dark by default**: the web interface opens in the dark theme. A theme already chosen in the account menu is kept.
- **Dark Glass refinement**: higher contrast and clarity on the dark sapphire theme without changing the brand palette, preserving GPU/CPU dithered gradients and reduced-transparency accessibility.
- **Tests**: full 76-check `netns-e2e.sh` (including UPnP and DHCP relay/options), live Linux `netns` DNSNova parity and per-client checks, 500k-rule and recursive memory benchmarks, and untouched `v1.4.1` binary rollback verification for every new feature individually and combined.

## 1.4.1 (2026-12-28)

A change that did not take full effect says so, and two people can edit settings at the same time. The settings file is that of 1.4.0, so going back from the boot menu keeps every setting. With High Availability, update the standby first: a primary on this version waits until its standby has it too before it syncs again.

- **Fixed: traffic shaping**: with shaping on, a new speed was refused and went back to the old one, and every other change brought a warning about shaping. New speeds apply, and shaping that is in place is left alone; a part that is missing is put back.
- **Fixed: High Availability**: a network added on the primary, or moved to another subnet, reached the standby with the primary's own address, and both answered at it. The standby now refuses the sync and names every network that needs an address of its own there; once it has one, syncing goes on by itself. Changes that wait for confirmation are no longer sent to the standby.
- **Several people, several windows**: settings changed elsewhere are no longer overwritten unnoticed. Edits to different items are combined; for the same item GateNova asks first. Changes made elsewhere are shown before they are applied or discarded, and an old window cannot confirm a newer change. The page follows changes made elsewhere, except while something is being edited.
- **API**: scripts work as before. One that should not overwrite others sends `draft_id` from `GET /api/v1/state` as the header `X-GateNova-Version`, and gets 409 when the pending changes are no longer the ones it read.
- **Country and threat lists**: they load together with the firewall rules, so there is no moment without them when a rule changes. If a list is damaged or does not load, the rest still does, and the page says what is missing.
- **Turning a service off**: GateNova checks that PPPoE, encrypted DNS, UPnP, SSH or High Availability has really stopped. If it has not, the change is taken back and the message names the service; before, it was reported as done.
- **Partly applied settings**: when the firewall and the network are up but something else could not be set, such as traffic shaping, a bar at the top names it. Loading the saved settings no longer reports success in that case.
- **Confirmation**: also asked for static routes and High Availability, and, where the interface is reached over WireGuard, for country blocking, threat feeds and port forwards that could close the way in. No longer asked for the time zone, the name of a network or a shaping speed. A confirmation that comes too late is refused, and the message says that the change has been rolled back.
- **Also fixed**: threat feeds chosen during a download were fetched only 12 hours later. An old configuration file that could not be removed was forgotten; it is reported and removed later.
- **Tests**: traffic shaping is tested against what the kernel really answers, and edits from two windows against each other.

## 1.4.0 (2026-12-27)

The installer has a new look, in line with OsNova's. What it asks and what it does is unchanged. The settings file is that of 1.3.9, so going back from the boot menu keeps every setting.

- **Installer**: one grey window on plain blue, set a little lower than the lighter ring around it, with thin edges lit from the upper left. It takes the place of the box with a black shadow and more boxes inside it. The chosen line, red for what will be erased and green for what is done stand out more. The name and the step are on a bright bar along the top. On the machine's own screen it uses exact colours and thin lines of its own; on a serial line and over SSH it draws the same window with the terminal's 16 colours. The console menu keeps its look, and gets the screen's usual colours back.
- **Progress bar**: it follows what has really been written to the disk, in place of jumping from step to step, and is one plain bar without a pattern or a block running through it.
- **Fixed**: three dots at the end of a line, as in "Waiting for the GateNova agent to start", showed as a block on the machine's screen, whose font has no such character.
- **Tests**: every screen of the installer must fill terminals of 24, 25, 30 and 50 rows exactly, with nothing cut off, and the console may only use characters its font has.

## 1.3.9 (2026-12-26)

What happens when saving fails or the power goes: the settings, the pending changes and the history stay whole, and what GateNova reports is what happened. A factory reset now erases everything it should. The settings file is that of 1.3.8, so going back from the boot menu keeps every setting.

- **Fixed: factory reset** left API tokens valid, and kept the custom certificate's private key, the DNS provider's credentials for automatic certificates, paused devices and the list of known devices. It now erases all that outlives a restart except the audit log. If you have reset a router that had API tokens, check System › Administration for tokens you do not know, or reset it again with this version.
- **Fixed: failed rollback**: when a change failed and going back to the saved settings failed too, the interface showed that the settings were not fully loaded, but the reply and the events still said the change had been reverted. They now say that going back failed, on a High Availability standby to its primary too.
- **Fixed: config history**: a damaged index made the history start over at number 1 and overwrite the oldest snapshots. The list is now made from the snapshots again, with what changed in each. With 50 entries, a full disk or a power cut at the wrong moment could leave an entry whose snapshot was gone.
- **Fixed: pending changes**: when they could not be saved, or discarded, the interface showed one state and a restart brought back the other. They now stay as they were, and the message says so.
- **Power cuts**: a saved file is on the disk, name included, before GateNova reports it as saved. Until now a power cut within a few seconds could bring the previous one back.
- **Tests**: a change is stopped at every single write, with the history full, and the router must start with the old or the new settings and a history that can be restored in full.

## 1.3.8 (2026-12-22)

Colours made for a screen at normal brightness, glass as thick at the sides as at the top, and a map that stands out from the cards around it. The settings file is that of 1.3.7, so going back from the boot menu keeps every setting.

- **Dark theme**: the page, the cards and the fields give about one and a half times as much light, in the same hues: every colour is scaled equally in red, green and blue, so nothing turns grey or pale. The gaps between cards stay darker than the cards. Values, labels and notes are three clear steps of brightness, and red, green and violet labels are easier to read.
- **Network Command Center**: the map is the one card in full light, from cyan at the top left to a little violet at the far corner, with the brightest edge; the edges of other cards are quieter. On a phone too.
- **Glass**: the edge of a card has the same thickness on all four sides, the banner's included. It was twice as thick along the top. Direction is shown by brightness alone, and nothing more is blurred.
- **Light theme**: darker text, clearer dividing lines and less grey along the inside of the cards; the backdrop keeps its colours. The blue button is a little deeper and its label heavier. With *Increase contrast* on, the button is deeper still, for a contrast of 4.5:1.
- **State dots**: on the dark theme they are sharp, with a small halo, and their green and blue are further apart.
- **Phone**: less of the page shows through the bar at the bottom, and the browser's own bar has the colour of the page's header.
- **Fixed**: a dark bar along the bottom of the phone's map and a faint line above its logo, both where a glow was cut off; the horizon of the large map ended in hard lines at the bottom and the sides; a thin line of the wrong colour at both ends of the main buttons.
- **Tests**: the dark theme is drawn in three ways, by CSS, by the GPU and, for the banner, by the CPU, and a test now fails when a colour is changed in one and not in the others.

## 1.3.7 (2026-12-22)

Wake-on-LAN from the device list, glass with a little more depth, and the built-in lists named as GateNova's own. The settings file is that of 1.3.6, so going back from the boot menu keeps every setting.

- **Wake-on-LAN**: an offline device has a *Wake* button in Devices, and every device has one in its dialog. GateNova sends the magic packet on the device's own network (its broadcast address, UDP port 9, three times), so a device can be woken from wherever the web interface is reachable, over WireGuard too. The device must have Wake-on-LAN turned on; GateNova cannot tell whether it woke. Waking is an administrator's action, recorded in the events and the audit log (`device_wake`). API: `POST /v1/devices/wake` with `mac`, and `lan` for a device GateNova has not seen.
- **Glass**: cards let a little more of the light behind them through, and their edges are sharp and have some thickness: a fine rim, a fine line of light inside the top, the light bent a little darker along the inside of the edge, and more light where the edge faces the top left. Nothing more is blurred, so it costs nothing. With *Reduce transparency* or *Increase contrast* on, cards stay plain.
- **Lists**: the DNS, country and firewall log pages say that ShieldNova and IPNova are made alongside GateNova. The hint for custom blocklists no longer suggests another project's lists.

## 1.3.6 (2026-12-22)

Country lists are taken only with IPNova's signature, and country blocking says when it has nothing to add on the way in. The settings file is that of 1.3.5, so going back from the boot menu keeps every setting.

- **Signed country lists**: IPNova now signs the checksums of its data (`SHA256SUMS.sig`, Ed25519), and GateNova checks that signature with the public keys it carries, both when it fetches newer lists and when an image is built. Before, the lists only had to match a checksum file from the same place, so a CDN or mirror that changed both would have been believed. Unsigned or wrongly signed lists are refused and the ones in use stay; until IPNova's data carries a signature, updates wait. More than one key can be carried, for a change of key.

- **Country blocking**: with nothing open to the internet (no port forward, WireGuard server, UPnP or pass rule on a WAN), new connections from outside are blocked anyway, and the page now says so. The note stays away while *Block the way out too* is on, since that still stops devices here reaching the chosen countries. That option now says it covers address blocks registered in those countries, and that some sites and apps may stop working.
- What counts as open to the internet is decided beside the code that writes the firewall rules, and a test fails if a feature ever lets new traffic in from a WAN without being counted. **Internet Exposure** uses the same checks, so it no longer lists a port forward or pass rule on a WAN that is off, for which no firewall rule exists.
- COMMERCIAL.md: country blocking, the log's countries and the built-in DNS lists are off until you turn them on.

## 1.3.5 (2026-12-22)

Protection you can see: the day's blocks hour by hour, what each protection holds, and where blocked addresses are registered. The DNS filter's built-in lists work again. The settings file is that of 1.3.4, so going back from the boot menu keeps every setting.

- **DNS filter**: the built-in lists had stopped downloading, because jsDelivr no longer serves the repository they came from and the files had moved. *Malware & phishing* and *Ads & trackers* are now ShieldNova's lists, fetched from jsDelivr and then GitHub. When neither answers, a list keeps blocking what it held at its last download instead of dropping out, and the page says which list failed. The page names the lists: free for personal use, while business use needs a ShieldNova license. Broader lists, such as HaGeZi's, can be added as custom lists.
- **Protection card**: the dashboard shows today's blocked packets hour by hour, in the firewall's time zone; point at or tap an hour for its count. Beside each protection is what it holds: ranges in the threat feeds, countries blocked, domains in the DNS filter.
- **Countries in the firewall log**: turn on *Countries* above the log to see where each public address is registered, from the IPNova lists that come with GateNova; the top source names its country too. Each browser keeps its own choice, and nothing is looked up online. Free for personal use; business use needs an IPNova license.

## 1.3.4 (2026-12-22)

Country blocking, the day's blocked count, and stricter checks on what GateNova accepts and how it is released. Going back to 1.3.3 from the boot menu keeps every setting except country blocking.

- **Country blocking**: Firewall › Country Blocking keeps new connections from chosen countries out, or lets only chosen countries in, by where their address blocks are registered, and can also stop devices on your networks from reaching those countries. Replies to connections your devices make are never touched, and private sources on the WAN side are never blocked. The lists are IPNova's, taken from the five internet registries and nothing else, and come with each GateNova version. With updates on, GateNova checks once a day for newer lists of the chosen countries, from jsDelivr and then GitHub or from a copy you name; every list must match IPNova's checksums and counts, and a large list that shrinks by half is refused, so a damaged copy never opens a country up. The rule tester and the firewall log know about it. The lists are free for personal use; business use needs an IPNova license.
- **Blocked today**: the banner shows how many packets the firewall has blocked since midnight, in place of the QoS state, and opens the firewall log. The count carries on when the rules are reloaded or GateNova restarts. Core Services calls the traffic shaper *Shaper*, and the column beside the map shows open connections.
- **Devices**: the list is in order of address, so 192.168.1.2 comes before 192.168.1.10, and a device with no name or known maker shows its MAC address instead of *Unknown device*.
- **Icons**: device kinds, network roles, the gateway modes and empty pages use the two-tone icons of the menu. Six old icons nothing used any more are gone.
- **Audit log**: described as it works: no one can edit or delete entries, the last 2,000 are kept, and every entry also goes to the system journal, so remote syslog keeps all of them. If the file cannot be written, Events says so.
- **Requests**: every request body must be a single JSON value within its size limit. A larger one is answered *Request too large* instead of being read cut off.
- **Releases**: the build tools are pinned to exact commits, and a release is built only after the full test suite, kernel and network namespace tests included, has passed on the tagged commit.
- **Phone**: on pages with three figures in a strip, such as Internet Exposure, lines divide all three again.

## 1.3.3 (2026-12-21)

Corrections to the interface. The settings file is that of 1.3.2, so going back from the boot menu keeps every setting.

- **Phone map**: the lines end at the same short distance from the logo at every width. They used to stretch with the screen, which left a wide gap on a phone held sideways.
- **Tabs**: on Firewall Rules, Diagnostics, DHCP and Events, the tabs are one rounded bar, and the open one is marked like the open page in the bar at the bottom of a phone.
- **Bottom bar**: the selected button has its border on all four sides. A highlight covered the top one, which looked white in the light theme.
- **Dashboard**: the titles and links of all cards share one height and weight, so cards side by side align.
- **Firewall Rules**: the note under *WAN Guard* is no longer cut off on a phone.

## 1.3.2 (2026-12-20)

Device makers from the current registry, and small corrections to the interface. The settings file is that of 1.3.1, so going back from the boot menu keeps every setting.

- **Device makers**: recent network cards from Intel, Apple, Samsung, Dell and others were listed as *Unknown device*, because the registry in the image, a Debian package, was from July 2024. GateNova now carries the full IEEE registry of December 2026 itself, including the small blocks that several makers share, which were not read before. Looking up a maker still asks nothing online. Names are shorter and in normal case. An address that a device makes up for itself, as phones do on Wi-Fi, has no maker and stays *Private MAC*.
- **Icons**: the states in the banner, Core Services and the map use the icons of the menu. VPN is a lock everywhere, and the globe has its full grid of lines.
- **Administration**: the TLS certificate runs across the page, so the two columns above it end on one line and the empty space at the lower left is gone.
- **Buttons and tiles**: the light under the pointer is a little brighter, and on the banner's states it follows the pointer instead of filling the whole tile. In the light theme, where the main button has a white label, its halo grows instead.
- **Banner**: the shield has a clear edge, a fine line of bright green in place of the haze around it.

## 1.3.1 (2026-12-20)

An interface release: a glass surface, a calmer dashboard and a window for every device. The firewall, the services and the settings file are those of 1.3.0, so going back from the boot menu keeps every setting.

- **Glass and Classic**: cards and bars of tinted glass over a softly lit page, in the light and the dark theme. *Classic* keeps the plain cards of 1.3.0. Choose in the account menu, or on a phone in the menu drawer. The dark theme's light is drawn once, with noise added before rounding so that slow gradients show no bands, and again only when the window or the theme changes. Without a GPU, or where less transparency, more contrast or forced colors are asked for, plain backgrounds are used.
- **Dashboard**: WAN status, the last five minutes of traffic and recent events stand beside the map, and the full traffic history opens on demand. *Protection Settings* says what is on and what is off; the score is gone. The figures under the map count port forwards, as the banner already has the number of rules.
- **When GateNova cannot be reached**: the dashboard and the menu say so, keep the last known state and show no rate as current. One lost request is asked again first, so waking a phone raises no false alarm.
- **Phone**: the banner keeps firewall, DNS, VPN, QoS and uptime in one row. The map starts as a single line, from the internet through GateNova to the devices, and opens in full.
- **Device window**: a device opens to its addresses, usage, open connections and recent firewall log entries, from the dashboard and from Devices, for read-only accounts too.
- **Icons and menus**: the menu, the phone's tab bar and page titles share one set of icons. Search results and drop-down menus are solid; in the dark theme the page showed through them.

## 1.3.0 (2026-12-20)

Scheduled firewall rules, pausing a device's internet and taking a line down by hand; device usage and line quality history; DHCP relay and options; tagged lines of every kind and an IPTV port; a refined interface.

- **Device usage history**: a device's window shows its internet traffic hour by hour for the last 24 hours and day by day for the last 30 days, and the device list sorts by usage today, over 7 days or over 30 days. It comes from the counters the kernel already keeps for each connection, fast-path flows included, so forwarding does no extra work. The 30-day total now covers exactly 30 days, today included; it counted 31.
- **Line quality history**: Gateways shows each WAN's latency, jitter, packet loss and downtime over the last 24 hours in 5-minute steps and the last 7 days by the hour, with a summary for the period. It is built from the health checks GateNova already sends, so nothing extra goes on the wire. Loss counts only probes sent while the line was up; the rest is downtime, so an outage does not read as 100% loss.
- **DHCP relay**: each network's DHCP is now Server, Relay or Off. Relay sends the network's requests to one or more DHCP servers elsewhere, on another network or across a VPN, while other networks are still served by GateNova; one network cannot be set to both. The servers' answers are let in as replies to GateNova's own requests, so the firewall opens nothing new. In a High Availability pair only the MASTER relays.
- **DHCP options**: a served network can also hand out NTP servers, a domain search list, a TFTP server and boot file, a proxy auto-config URL, vendor-specific data, or any other option by number. Each option accepts only the kind of value it is defined for, so a value that would stop dnsmasq, and with it DHCP and DNS on every network, is refused when it is saved; a test hands dnsmasq every option number and value kind GateNova accepts.
- **Scheduled firewall rules**: a rule can apply only at certain times, on chosen days, past midnight too, in GateNova's time zone with daylight saving time. When a block starts, the open connections it now blocks are closed; when an allowing rule ends, the connections it alone let through are. Only those: each open connection is checked against the full rule order, so a device's other traffic, its web interface session and what other rules allow carry on. The rule list shows whether each schedule is on now. Tested in network namespaces against the real kernel, from the minute a rule starts.
- **Pause internet**: a device's window pauses its internet for 30 minutes, an hour, until morning or until resumed. It takes effect at once, with no apply: the device starts nothing new on the internet, its open internet connections are closed, and its local traffic carries on. The kernel ends a timed pause on time by itself, and a pause outlives a restart. Only new connections are checked, so nothing else pays for it.
- **Disconnect, connect and reconnect a WAN**: Gateways can take a line down by hand and bring it back, or redial a PPPoE session and renew a DHCP lease, at once and without an apply. A disconnected line is down for multi-WAN right away and its connections close, so devices carry on over the other lines without waiting; it is no outage in the line quality history and no warning in the event log. Disconnecting asks first and says where traffic goes. It is not a setting: a restart connects every enabled line.
- **New devices are new**: GateNova remembers every device it has seen, so a device is announced (event log, and notifications when switched on) only the first time it joins, not again each time its lease runs out. Devices with a fixed address and on relayed networks count too. A phone that comes back with a new private address under its known name is noted, not announced. The device list marks devices first seen in the last day. On the first start nothing is announced for ten minutes, since what joins then was already there.
- **Tagged lines of every kind**: a DHCP or static WAN can carry a VLAN tag, as PPPoE already could; some fiber providers require one.
- **IPTV port**: Interfaces › IPTV passes the provider's TV VLAN, untouched, to a port of its own, where the set-top box gets its address from the provider and talks to it as if plugged into the modem. The VLAN can share the port with the internet line, tagged or not, and keeps working while that line is disabled. GateNova gives the bridge no address, and drops on arrival the copies of every broadcast and multicast frame a Linux bridge hands its host, the TV streams included, so they never reach its firewall or connection tracking. A new test applies the generated interface units with the real systemd-networkd in network namespaces: a DHCP lease on a tagged line, the set-top box's lease through the bridge, and TV multicast reaching the set-top box but not GateNova.
- **Interface**: on a phone the tab bar floats above the page as a pane of glass; in the light theme cards have an edge that darkens toward the bottom under a fine highlight; fields sit slightly into their card; dialogs close with a round button of their own; buttons and choices light up where the pointer is, and under the finger while pressed. Nothing moves or glows on its own.
- **Frosted glass in every browser**: the top bar, the sidebar, the phone's tab bar and the backdrop behind dialogs were blurred only in Safari; Chrome, Edge and Firefox drew them plain, because the CSS build kept only Safari's form of the property. A test now checks the built CSS.
- **Settings checks**: two networks with the same VLAN tag on two ports of one bridge are refused (only one of them could ever work); swapping the order of WANs or LANs is a change to apply, since a WAN's routing table and the network that always reaches the web interface follow it; the set-top box's port must be a network port, not an interface GateNova creates. Settings a router already runs still load.
- **Usage history**: when daylight saving time ends, the hour that happens twice counts as two hours; it was one.
- **Small screens**: on a phone 320 pixels wide, device addresses stay whole and the top bar no longer crowds the logo; a WAN, LAN or IPTV page says so when it cannot read the network ports; packet loss just short of total shows as >99%.
- **PPPoE VLAN tag**: saving a PPPoE line, in the WAN page or in Quick setup, did nothing once a VLAN tag was typed; it saves now.
- **Saved on shutdown**: device usage and line quality are written whenever GateNova shuts down, also from the console or SSH; before, only a restart from the web interface saved them, and up to five minutes of usage could be lost.
- **Post-quantum key exchange**: the web interface and SSH agree on keys with ML-KEM-768 and X25519 together; tests now keep it that way, so a later change cannot drop it unnoticed.

## 1.2.1 (2026-12-19)

Fixes for 1.2.0. **A High Availability node updated from 1.1.0 with its peer address or a virtual IP in a DHCP range or static lease now starts normally**: under 1.2.0 its network settings were not written at boot, so it could be reached only from the console. Update from 1.1.0 straight to 1.2.1.

- **High Availability update**: such a node runs with its settings, shows *Settings need an update* in System Health, and asks for the addresses to be moved out of the DHCP range before other changes can be applied.
- **Installed updates**: an update written to the spare slot stays visible until the reboot (top bar, sidebar, dashboard, console and Update page) with a *Reboot now* button, instead of *Up to date*. A version that failed to start, after which the boot loader went back to the running one, is not shown as waiting.
- **HTTPS certificate**: the self-signed certificate names GateNova's current hostname, domain, LAN addresses and High Availability virtual IPs, and is made again when one of them changes. A certificate that already names them all is kept.
- **Devices**: shows each device's manufacturer from its MAC address (the IEEE registry is part of the image), *Private MAC* for randomized addresses, and the name from DNS host entries when a device sends none.
- **Firewall log**: broadcast and multicast drops, and late packets of closed TCP connections, are no longer logged. They are still dropped and counted.
- **Connection tracking**: an idle UDP flow is kept for 60 seconds, and for 180 seconds once traffic has gone both ways (30 and 120 before), so calls and games with sparse traffic are not cut.
- **Console**: the interface table fits addresses of up to 16 characters.

## 1.2.0 (2026-12-19)

Redesigned web interface, guided installer and console, alongside High Availability and firewall tool upgrades. Both nodes of a High Availability pair must run 1.2.0: the settings sync key and the VRRP settings changed. Install the update on both nodes, then reboot the Standby and, as soon as it is back, the Primary: until both run 1.2.0 they do not recognize each other, and both may hold the virtual IPs.

- **High Availability**: DHCP now hands out each LAN's virtual IP as gateway and DNS server, and only the MASTER serves DHCP, so a takeover no longer strands clients on the failed node and the two nodes never lease the same addresses. The peer address and virtual IPs may no longer lie in a DHCP range or static lease; a system updated with them there keeps running and asks for them to be moved before other changes can be applied.
- **High Availability hand-over**: *Hand over to peer* replaces *Trigger failover*. It pauses VRRP on the MASTER so the peer takes the virtual IPs even with preempt on (a restart used to let the node take them straight back), until *Resume*. Settings changes reload keepalived instead of restarting it, so the virtual IPs no longer drop.
- **High Availability security**: the sync key is derived from the shared secret with PBKDF2-SHA256, each sync message is accepted only once, and keepalived no longer sends a value derived from the secret in clear text with every VRRP advertisement.
- **High Availability standby**: the standby's web interface says that its settings come from the primary and that changes made there are replaced at the next sync.
- **Block IP and quarantine**: open connections are now closed after the change is applied, when the block exists. They used to be closed when the rule was only added to the pending changes, so the other side could reconnect and keep the connection open after the block. Closing by address now includes port-forwarded connections, and quarantine includes the device's IPv6 addresses.
- **Rule match test**: uses GateNova's current addresses, WAN networks and IPv6 LAN prefixes, and the threat feed lists. It no longer reports WireGuard as blocked on a DHCP or PPPoE WAN, a private source from the WAN's own network as blocked, or a guest network's IPv6 traffic to a trusted LAN as allowed.
- **Threat feeds**: a feed that fails to download keeps blocking with its previous list, and a failed update is retried after 5 minutes, 15 minutes, 1 hour and then every 3 hours instead of 12 hours later. Threat feeds have their own page under Firewall.
- **Audit log**: records whether GateNova carried out an action, instead of "ok" for every request.
- **Sizes**: disk and memory sizes are in GiB and MiB, as hypervisors and the partition layout count them: the installer showed a 12 GiB virtual disk as "12.9 GB". Traffic volumes and file sizes are in decimal GB and MB, like the rates; they were binary sizes labeled GB.
- **Web interface**: redesigned dashboard featuring the interactive Network Command Center topology, live Security Posture ring and recommendations, circular System Health gauges, bright airy light mode by default alongside a refined slate-navy dark mode (WCAG AA contrast across all 28 pages), and full mobile responsiveness. The traffic chart shows seconds in short windows instead of minutes and seconds alone or repeated minute labels. Also fixed unsaved form resets on High Availability and Threat Feeds, masked HA sync secrets in Config History snapshots, included policy routes in Alias reference checks and renames, and improved cascade cleanup when deleting networks or WANs.
- **Console & installer**: redesigned 5-step guided installer with a clean borderless light-gray dialog, 3D recessed inner panels, calm red/green status text, plain wording, *Power off* everywhere, and 8 GB target disk support; redesigned cyan-framed console with responsive dual-column interfaces and system telemetry on wide SSH terminals and built-in `?` / `F1` help.

## 1.1.0 (2026-12-19)

High Availability, automated threat intelligence, and firewall operational polish for **GateNova**.

- **High Availability (Active/Standby)**: unicast VRRP failover (`gatenova-ha.service`) with floating LAN and static WAN virtual IPs, live MASTER/BACKUP/FAULT state tracking, manual failover trigger, split-brain and peer-health alerting, and AES-256-GCM encrypted, replay-protected live configuration synchronization from Primary to Standby (preserving each node's local identity and management IPs).
- **Automated Threat IP Intelligence Feeds**: built-in Malware & Botnet Netblocks (Spamhaus DROP) and Active Internet Scanners (CINS Army) feeds plus custom HTTPS IP/CIDR blocklists and allowlist overrides, automatically rejecting private/loopback/oversized ranges, refreshing every 12 hours, and reloading kernel sets atomically with live inbound and outbound drop counters.
- **Firewall Visibility & Built-In Telemetry**: rate-limited logging for default-deny, WAN guard, zone isolation, quarantine, threat-feed, and management protection blocks enabled by default (with an admin toggle on the Firewall Log page), live packet and byte hit counters for every built-in protection rule, color-coded Blocked/Rejected/Allowed action badges, action filtering, and human-readable interface and rule names.
- **Active Connection Kill & Instant Block**: terminate individual connections from **Diagnostics › States** (`Kill State`), and automatically sever active sessions immediately whenever an IP is blocked from the Firewall Log or a device is quarantined.
- **One-Click Device Quarantine / Pause**: instantly isolate any LAN client from internet and cross-LAN forwarding by MAC address directly from the **Devices** page while preserving router management access, with one-click restore.
- **Firewall Rule Match Tester (Policy Lookup)**: simulate any packet (ingress interface, protocol, source IP, destination IP, and port) against the live policy stack—WAN guard, port forwards, anti-lockout/essential rules, ordered user rules, zone policies, and default deny—to see the exact matching rule and verdict in milliseconds.
- **WireGuard Tunnel as Policy-Based Routing Gateway**: steer specific LANs, VLANs, hosts, or ports out through a WireGuard exit tunnel (`0.0.0.0/0` peer in its own routing table with automatic tunnel NAT) with health-aware failover or strict kill-switch drop mode.

## 1.0.0 (2026-12-18)

Initial release of **GateNova**, a modern firewall and network operating system for x86-64 machines and virtual machines, built from Debian 13 packages with Go 1.27.5 and managed from the browser.

- **Firewall & WAN security**: stateful per-network firewall rules with live per-rule, per-forward, WAN-guard, and default-drop packet/byte hit counters (with in-place counter reset), host and port aliases, WAN anti-spoofing/reserved/private-source guard, IP-options filtering, real-time filterable firewall log with one-click source IP blocking, port forwarding with NAT loopback, per-network UPnP/NAT-PMP, internet exposure audit, and kernel fast-path flow offloading with accurate per-device byte accounting.
- **WAN, Multi-WAN & policy-based routing**: DHCP, PPPoE (including VLAN-tagged), and static WANs with IPv6 prefix delegation; multi-WAN failover or weighted load balancing with live latency, jitter, and loss probes; ordered IPv4 policy routes with live health-aware failover or strict kill-switch drop mode; static routes and dynamic DNS (Cloudflare, DuckDNS, dynv6, No-IP, and custom HTTPS endpoints).
- **Networks, DHCP, encrypted DNS & filtering**: untagged LANs, bridges, and 802.1Q VLANs with trusted, IoT, guest, or custom isolation; DHCP with static leases and custom per-LAN DNS servers; local DNS with rebinding protection and optional DNSSEC; unprivileged DNS forwarder (`novad dns-proxy`) supporting DNS over TLS/HTTPS (Cloudflare, Quad9, Google, DNSNova, or custom servers) and built-in malware, phishing, ad/tracker, and custom domain filtering with live block counters and top-blocked reporting.
- **WireGuard VPN**: remote-access devices with one-time QR code and `.conf` generation plus site-to-site tunnels.
- **Enterprise administration & TLS**: administrator and read-only accounts, PBKDF2-SHA256 password hashing with lockout protection, TOTP two-step verification with recovery codes, optional SSH access restricted to the console menu for administrators (keys or password + 2FA), custom PEM TLS certificate upload and automatic ACME DNS-01 certificates (Let's Encrypt, staging, or custom corporate ACME CA via Cloudflare or webhook) with zero-downtime hot reload and automatic DNS SAN allowlisting, plus configurable HTTPS port with live rebinding.
- **Safe changes, backups & auditing**: single-file configuration (`config.json`) with pending changes, automatic rollback window for access-affecting edits, 50-version configuration history, AES-256-GCM encrypted backups (`.gnbackup`) with pre-restore visual diff preview, an immutable append-only searchable audit log with CSV export, audited clearing of operational log views and firewall counters, and one-click clearing of failed service alerts.
- **Monitoring, diagnostics & automation**: comprehensive health summary with active alert inspection, real-time traffic and network map, per-device active/idle/offline tracking with IPv6 support, CAKE traffic shaping, live packet capture with Wireshark `.pcap` export, email/webhook alerts (JSON, Discord, Slack, ntfy), RFC 5424 remote syslog, scoped Bearer API tokens, and native Prometheus `/metrics` exposition.
- **Immutable A/B system, console & installer**: read-only erofs system slots with automatic three-boot rollback, visible `[ OK ]` boot progress, signed online and offline file updates (`.update`) with mirror support, weekly SSD/VM disk trim, live auto-refreshing console telemetry dashboard (tty1, serial, and SSH), and a guided 3-step UEFI installation ISO (`gatenova-<version>.iso`, with a Live mode option) plus disk, Proxmox/KVM (`.qcow2`), VMware (`.vmdk`), and Hyper-V (`.vhdx`) images.
