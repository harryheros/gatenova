// The menu, shared by the sidebar and the search in the top bar.
export type Item = { label: string; path: string }
// tint: the colour of the group's icon tile in the menu.
export type Group = { label: string; icon: string; tint: string; path?: string; items?: Item[] }

export const nav: Group[] = [
  { label: 'Dashboard', icon: 'dashboard', tint: 'blue', path: '/' },
  { label: 'Interfaces', icon: 'interfaces', tint: 'teal', items: [{ label: 'WAN', path: '/interfaces/wan' }, { label: 'LAN', path: '/interfaces/lan' }, { label: 'IPTV', path: '/interfaces/iptv' }] },
  { label: 'Firewall', icon: 'firewall', tint: 'indigo', items: [
    { label: 'Rules', path: '/firewall/rules' }, { label: 'Port Forwards', path: '/firewall/forward' },
    { label: 'Aliases', path: '/firewall/aliases' }, { label: 'Threat Feeds', path: '/firewall/threats' },
    { label: 'Country Blocking', path: '/firewall/countries' }, { label: 'Internet Exposure', path: '/firewall/exposure' } ] },
  { label: 'Services', icon: 'services', tint: 'indigo', items: [
    { label: 'DHCP Server', path: '/services/dhcp' }, { label: 'DNS', path: '/services/dns' }, { label: 'Traffic Shaper', path: '/services/qos' },
    { label: 'Dynamic DNS', path: '/services/ddns' }, { label: 'UPnP', path: '/services/upnp' } ] },
  { label: 'VPN', icon: 'key', tint: 'sky', items: [{ label: 'WireGuard', path: '/vpn/wireguard' }] },
  { label: 'Routing', icon: 'routing', tint: 'purple', items: [
    { label: 'Gateways', path: '/routing/gateways' }, { label: 'Policy Routes', path: '/routing/policy' }, { label: 'Static Routes', path: '/routing/static' } ] },
  { label: 'Status', icon: 'status', tint: 'azure', items: [
    { label: 'Devices', path: '/status/devices' }, { label: 'Firewall Log', path: '/status/log' }, { label: 'Events', path: '/status/events' } ] },
  { label: 'Diagnostics', icon: 'diagnostics', tint: 'gray', path: '/diagnostics' },
  { label: 'System', icon: 'system', tint: 'gray', items: [
    { label: 'General', path: '/system/general' }, { label: 'Administration', path: '/system/admin' },
    { label: 'High Availability', path: '/system/ha' },
    { label: 'Notifications', path: '/system/notify' },
    { label: 'Config History', path: '/system/history' }, { label: 'Backup & Restore', path: '/system/backup' },
    { label: 'Update & Power', path: '/system/update' } ] },
]

/** Every page in the menu, with the group it belongs to. */
export const pages: { label: string; group: string; path: string }[] = nav.flatMap(g =>
  g.path ? [{ label: g.label, group: '', path: g.path }] : (g.items ?? []).map(i => ({ label: i.label, group: g.label, path: i.path })))

/** Extra words a page is found by in the search. */
export const keywords: Record<string, string> = {
  '/': 'dashboard home overview traffic health',
  '/interfaces/wan': 'internet pppoe dhcp static ipv6 isp mtu vlan tag',
  '/interfaces/lan': 'network vlan guest iot bridge subnet',
  '/interfaces/iptv': 'tv television set-top box stb vlan bridge port',
  '/firewall/rules': 'allow block pass drop schedule time weekdays',
  '/firewall/forward': 'nat open port dnat',
  '/firewall/aliases': 'groups hosts ports ip subnet',
  '/firewall/threats': 'threat feeds blocklist reputation spamhaus drop cins scanners botnet malware',
  '/firewall/countries': 'country countries geoip geo-ip geoblocking region nation ipnova allow only',
  '/firewall/exposure': 'open ports reachable internet',
  '/services/dhcp': 'lease fixed address static reservation dns server relay options ntp tftp pxe',
  '/services/dns': 'upstream resolver forwarder hosts rebinding encrypted dot doh tls https dnssec quad9 cloudflare dnsnova filter blocklist malware phishing ads',
  '/services/qos': 'cake shaping bufferbloat speed',
  '/services/ddns': 'dynamic dns cloudflare duckdns no-ip dynv6',
  '/services/upnp': 'nat-pmp games consoles',
  '/vpn/wireguard': 'vpn tunnel phone qr site-to-site peer',
  '/routing/gateways': 'multi-wan failover balance health monitor ip ping disconnect reconnect quality latency jitter loss',
  '/routing/policy': 'policy routing pbr steer wan kill switch failover source destination',
  '/routing/static': 'route static gateway subnet',
  '/status/devices': 'clients usage traffic pause new',
  '/status/log': 'firewall log blocked',
  '/status/events': 'notifications alerts history audit log compliance',
  '/diagnostics': 'ping traceroute lookup dns states arp neighbors routes capture pcap wireshark tcpdump',
  '/system/general': 'hostname time zone domain dns servers isp',
  '/system/admin': 'password accounts users two-step totp sign-in ssh keys port https rollback certificate tls acme letsencrypt tokens api metrics prometheus',
  '/system/ha': 'high availability ha failover vrrp cluster active standby virtual ip vip sync keepalived',
  '/system/notify': 'email webhook syslog alerts discord slack ntfy',
  '/system/history': 'config changes revert restore',
  '/system/backup': 'export import restore file encrypt passphrase diff',
  '/system/update': 'upgrade firmware reboot power off shutdown version',
}
