// In-browser stand-in for the router, used by the demo build only.
// It mimics the agent's API closely enough to click through every page.
import { ifName, wanIfName, wanTag } from './net'
import type { Config, Change, RouterState, Status, TrafficPoint, HistoryEntry, EventItem, Device, EncryptedServer, UsageHistory, QualityHistory, QualityPoint } from './types'
import { presetServers } from './dns'

// The countries IPNova's lists have, and the IPv4 sizes of the largest.
const mockCountries = 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ CA CD CF CG CH CI CK CL CM CN CO CR CU CV CW CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(' ')
const mockCountrySizes: Record<string, number> = { US: 30333, DE: 8762, RU: 8707, GB: 8287, CN: 5523, JP: 3266, BR: 7120, IN: 4110, FR: 4980, NL: 5210 }

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v))

// Demo keys look real but are random: the demo cannot do X25519.
function fakeKey(): string {
  const b = new Uint8Array(32)
  crypto.getRandomValues(b)
  return btoa(String.fromCharCode(...b))
}

const initial: Config = {
  schema: 1,
  system: { hostname: 'gatenova', domain: 'lan', timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'America/Los_Angeles', flow_offload: true },
  wans: [
    { id: 'wan1', name: 'Fiber', device: 'enp1s0', type: 'dhcp', enabled: true, ipv6: { enabled: true, prefix_hint: 56 }, priority: 1, weight: 3, monitor: ['1.1.1.1', '8.8.8.8'], qos: { enabled: true, download_mbps: 940, upload_mbps: 880 } },
    { id: 'wan2', name: 'Cable', device: 'enp2s0', type: 'pppoe', enabled: true, pppoe: { username: 'user@isp.net', password: 'secret123', service: '', vlan: 0 }, ipv6: { enabled: false, prefix_hint: 56 }, priority: 2, weight: 1, monitor: ['1.1.1.1', '9.9.9.9'], qos: { enabled: false, download_mbps: 0, upload_mbps: 0 } },
    { id: 'wan3', name: 'LTE backup', device: 'enp5s0', type: 'static', enabled: true, static: { address: '192.0.2.10/24', gateway: '192.0.2.1', dns: [] }, ipv6: { enabled: false, prefix_hint: 56 }, priority: 3, weight: 1, monitor: ['8.8.8.8'], qos: { enabled: false, download_mbps: 0, upload_mbps: 0 } },
  ],
  multiwan: { mode: 'failover', interval_sec: 5, fail_count: 3 },
  lans: [{
    id: 'lan', name: 'LAN', role: 'trusted', devices: ['enp3s0', 'enp4s0'], address: '192.168.1.1/24',
    dhcp: { enabled: true, start: '192.168.1.20', end: '192.168.1.250', lease_hours: 12, static_leases: [
      { mac: '3c:22:fb:14:4a:3c', ip: '192.168.1.10', name: 'nas' },
      { mac: '3c:22:fb:15:4a:43', ip: '192.168.1.11', name: 'printer' },
    ], dns: [], options: [{ code: 42, type: 'ip', value: '192.168.1.10' }] },
    ipv6: { enabled: true, subnet_id: 0 },
  }, {
    id: 'guest', name: 'Visitors', role: 'guest', devices: [], vlan: 30, parent: 'enp3s0', address: '192.168.30.1/24',
    dhcp: { enabled: true, start: '192.168.30.20', end: '192.168.30.250', lease_hours: 4, static_leases: [], dns: [] },
    ipv6: { enabled: true, subnet_id: 3 },
  }],
  dns: { upstream: 'auto', servers: [], encrypted: { provider: 'cloudflare', protocol: 'dot', servers: [], fallback: false }, filter: { enabled: false, malware: true, ads: false, custom_lists: [], blocked_domains: [], allowed_domains: [] }, dnssec: false, hosts: [{ name: 'nas.lan', ip: '192.168.1.10' }] },
  firewall: {
    aliases: [
      { name: 'admins', type: 'hosts', values: ['192.168.1.103', '192.168.1.104'], description: 'Admin laptops' },
      { name: 'web', type: 'ports', values: ['80', '443', '8080'], description: 'Web ports' },
    ],
    rules: [
      { id: 'r-block-telnet', interface: 'lan', enabled: true, action: 'block', family: 'any', protocol: 'tcp', source: 'any', destination: 'any', dest_port: '23', log: true, description: 'Block outbound Telnet' },
      { id: 'r-ipad-night', interface: 'lan', enabled: true, action: 'block', family: 'any', protocol: 'any', source: '192.168.1.106', destination: 'any', dest_port: '', log: false, description: 'iPad off on school nights',
        schedule: { days: ['sun', 'mon', 'tue', 'wed', 'thu'], start: '21:30', end: '07:00' } },
      { id: 'r-wan-ping', interface: 'wan1', enabled: false, action: 'pass', family: 'ipv4', protocol: 'icmp', source: 'any', destination: 'self', dest_port: '', log: false, description: 'Allow ping from internet' },
    ],
    log_default_drop: true,
    quarantined: [],
    threat_feeds: { enabled: false, malware: true, scanners: false, custom_lists: [], allowed_ips: [] },
    countries: { enabled: false, mode: 'block', codes: [], outbound: false, update: false },
  },
  port_forwards: [
    { id: 'pf-nas', name: 'NAS HTTPS', enabled: true, wan: 'any', protocol: 'tcp', external_port: '8443', internal_ip: '192.168.1.10', internal_port: '443', source: 'any', reflection: true },
  ],
  management: { https_port: 443, allow_lans: ['lan'], confirm_seconds: 60, ssh: { enabled: false, port: 22, keys_only: false } },
  wireguard: { enabled: true, listen_port: 51820, private_key: fakeKey(), public_key: 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=', address: '10.66.0.1/24', role: 'trusted', endpoint: '', peers: [
    { id: 'p-phone', name: "Alex's phone", enabled: true, kind: 'device', public_key: fakeKey(), preshared_key: fakeKey(), address: '10.66.0.2/32', networks: [], endpoint: '', keepalive: 0, full_tunnel: true },
    { id: 'p-office', name: 'Office', enabled: true, kind: 'site', public_key: fakeKey(), preshared_key: '', address: '', networks: ['172.16.10.0/24'], endpoint: 'office.example.com:51820', keepalive: 25, full_tunnel: false },
  ] },
  routes: [{ id: 'r-lab', enabled: true, destination: '10.50.0.0/16', gateway: '192.168.1.2', description: 'Lab router' }],
  policy_routes: [
    { id: 'pr-guest', name: 'Guest via Cable', enabled: true, source: 'guest-net', destination: 'any', protocol: 'any', dest_port: '', wan: 'wan2', fallback: 'default' },
  ],
  ddns: [{ id: 'd-home', enabled: true, provider: 'cloudflare', hostname: 'home.example.com', wan: 'wan1', username: '', token: 'demo-token', url: '' }],
  upnp: { enabled: false, wan: 'wan1', lans: ['lan'] },
  iptv: { enabled: false },
  notify: { email: { enabled: false, server: '', port: 587, security: 'starttls', username: '', password: '', from: '', to: [] }, webhooks: [],
    events: { wan_down: true, login_failures: true, new_device: false, config_change: false }, min_outage_minutes: 5 },
  syslog: { enabled: false, server: '', port: 514, protocol: 'udp' },
  update: { offline: false, url: '' },
  ha: { enabled: false, role: 'primary', virtual_router_id: 51, priority: 120, preempt: false, sync_interface: 'lan', peer_address: '', sync_port: 9443, shared_secret: '', virtual_ips: [] },
}

let running = clone(initial)
let candidate = clone(initial)
const newID = () => Array.from(crypto.getRandomValues(new Uint32Array(4)), n => n.toString(16).padStart(8, '0')).join('')
let draftID = newID()
let expired = ''
let confirm: { id: string; deadline: number; seconds: number; prev: Config; next: Config; changes: Change[]; timer: number } | null = null
let authed = false
let password = ''
let sshKeys: { type: string; fingerprint: string; comment: string }[] = []
let apiTokens: { id: string; name: string; role: 'admin' | 'viewer'; prefix: string; owner: string; created: string; last_used?: string }[] = []
let tlsCert = {
  custom: false,
  subject: 'GateNova gatenova',
  issuer: 'GateNova gatenova',
  sans: ['gatenova', 'gatenova.lan', 'localhost', '192.168.1.1'],
  not_before: new Date(Date.now() - 86400e3).toISOString(),
  not_after: new Date(Date.now() + 3650 * 86400e3).toISOString(),
  fingerprint: '4A:9C:1E:73:2B:08:F1:5D:88:12:4C:9E:00:AB:CD:EF:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:01',
  expired: false,
  expiring_soon: false,
}
let acmeCfg = { enabled: false, domain: '', email: '', ca: 'letsencrypt', directory_url: '', provider: 'cloudflare', has_token: false, webhook_url: '', last_error: '' }
let me = 'admin'
let users: { name: string; role: string; totp: boolean; created: string }[] = []
let history: HistoryEntry[] = [{ id: 1, time: new Date(Date.now() - 86400e3 * 3).toISOString(), summary: [{ section: 'system', text: 'Factory defaults' }], note: 'factory' }]
const snapshots = new Map<number, Config>([[1, clone(initial)]])
let events: EventItem[] = []
let eventId = 0
let fwLogClearedAt = 0
let fwStatsReset = false
let mockHAMaster = true
let mockHAPaused = false
const started = Date.now() - (2 * 86400 + 14 * 3600 + 32 * 60) * 1000

function addEvent(level: EventItem['level'], text: string, ago = 0) {
  events.unshift({ id: ++eventId, time: new Date(Date.now() - ago).toISOString(), level, text })
  events = events.slice(0, 200)
}
addEvent('info', 'Daily report: 12.3 GB down, 4.8 GB up', 9.5 * 3600e3)
addEvent('warn', 'Blocked inbound probe from 185.199.110.153', 1.9 * 3600e3)
addEvent('info', 'New device: iphone (192.168.1.106)', 1.4 * 3600e3)
addEvent('success', 'Fiber is up (203.0.113.45)', 0.3 * 3600e3)

function byId<T>(a: T[], b: T[], id: (x: T) => string, label: (x: T) => string, what: string, sec: string, out: Change[]) {
  const am = new Map(a.map(x => [id(x), x]))
  const bs = new Set(b.map(id))
  for (const y of b) {
    const x = am.get(id(y))
    if (!x) out.push({ section: sec, text: `Added ${what} "${label(y)}"` })
    else if (JSON.stringify(x) !== JSON.stringify(y)) out.push({ section: sec, text: `Modified ${what} "${label(y)}"` })
  }
  for (const x of a) if (!bs.has(id(x))) out.push({ section: sec, text: `Deleted ${what} "${label(x)}"` })
}

function diff(a: Config, b: Config): Change[] {
  const out: Change[] = []
  const eq = (x: unknown, y: unknown) => JSON.stringify(x) === JSON.stringify(y)
  if (!eq(a.system, b.system)) out.push({ section: 'system', text: 'System settings' })
  byId(a.wans, b.wans, w => w.id, w => w.name, 'WAN', 'wan', out)
  const order = <T extends { id: string }>(x: T[], y: T[]) => x.map(e => e.id).join() !== y.map(e => e.id).join() && [...x.map(e => e.id)].sort().join() === [...y.map(e => e.id)].sort().join()
  if (order(a.wans, b.wans)) out.push({ section: 'wan', text: 'Reordered WANs' })
  if (!eq(a.multiwan, b.multiwan)) out.push({ section: 'multiwan', text: 'Multi-WAN settings' })
  byId(a.lans, b.lans, l => l.id, l => l.name, 'LAN', 'lan', out)
  if (order(a.lans, b.lans)) out.push({ section: 'lan', text: 'Reordered LANs' })
  if (!eq(a.dns, b.dns)) out.push({ section: 'dns', text: 'DNS settings' })
  byId(a.firewall.aliases, b.firewall.aliases, x => x.name, x => x.name, 'alias', 'alias', out)
  byId(a.firewall.rules, b.firewall.rules, r => r.id, r => r.description || r.id, 'firewall rule', 'rule', out)
  const ai = a.firewall.rules.map(r => r.id).join(), bi = b.firewall.rules.map(r => r.id).join()
  if (ai !== bi && [...a.firewall.rules.map(r => r.id)].sort().join() === [...b.firewall.rules.map(r => r.id)].sort().join())
    out.push({ section: 'rule', text: 'Reordered firewall rules' })
  if ((a.firewall.log_default_drop ?? true) !== (b.firewall.log_default_drop ?? true))
    out.push({ section: 'firewall_log', text: (b.firewall.log_default_drop ?? true) ? 'Enabled default drop logging' : 'Disabled default drop logging' })
  const qa = new Set(a.firewall.quarantined ?? []), qb = new Set(b.firewall.quarantined ?? [])
  for (const m of qb) if (!qa.has(m)) out.push({ section: 'firewall_quarantine', text: `Quarantined device ${m}` })
  for (const m of qa) if (!qb.has(m)) out.push({ section: 'firewall_quarantine', text: `Released quarantined device ${m}` })
  if (!eq(a.firewall.threat_feeds, b.firewall.threat_feeds)) out.push({ section: 'firewall_feeds', text: 'Threat IP feed settings' })
  if (!eq(a.firewall.countries, b.firewall.countries)) out.push({ section: 'firewall_countries', text: 'Country blocking settings' })
  byId(a.port_forwards, b.port_forwards, p => p.id, p => p.name, 'port forward', 'forward', out)
  if (!eq(a.management, b.management)) out.push({ section: 'management', text: 'Management settings' })
  if (!eq({ ...a.wireguard, peers: [] }, { ...b.wireguard, peers: [] })) out.push({ section: 'vpn', text: 'WireGuard settings' })
  byId(a.routes, b.routes, r => r.id, r => r.destination, 'route to', 'route', out)
  byId(a.policy_routes, b.policy_routes, r => r.id, r => r.name || r.id, 'policy route', 'policy_route', out)
  const pai = a.policy_routes.map(r => r.id).join(), pbi = b.policy_routes.map(r => r.id).join()
  if (pai !== pbi && [...a.policy_routes.map(r => r.id)].sort().join() === [...b.policy_routes.map(r => r.id)].sort().join())
    out.push({ section: 'policy_route', text: 'Reordered policy routes' })
  byId(a.ddns, b.ddns, d => d.id, d => d.hostname, 'dynamic DNS', 'ddns', out)
  if (!eq(a.upnp, b.upnp)) out.push({ section: 'upnp', text: 'UPnP settings' })
  if (!eq(a.iptv, b.iptv)) out.push({ section: 'iptv', text: 'IPTV settings' })
  if (!eq(a.notify, b.notify)) out.push({ section: 'notify', text: 'Notification settings' })
  if (!eq(a.syslog, b.syslog)) out.push({ section: 'syslog', text: 'Remote syslog settings' })
  if (!eq(a.update, b.update)) out.push({ section: 'update', text: 'Update settings' })
  byId(a.wireguard.peers, b.wireguard.peers, p => p.id, p => p.name, 'VPN peer', 'peer', out)
  if (!eq(a.ha, b.ha)) out.push({ section: 'ha', text: 'High Availability settings' })
  byId(a.devices ?? [], b.devices ?? [], d => d.mac.toLowerCase(), d => d.name || d.mac, 'device details', 'device', out)
  return out
}
// Like the router: a new LAN address allows at least three minutes.
const confirmWindow = (a: Config, b: Config) =>
  a.lans.some(l => b.lans.find(x => x.id === l.id && x.address !== l.address)) ? Math.max(180, b.management.confirm_seconds) : b.management.confirm_seconds
// Keep this decision in step with internal/config/confirm.go.
function needsConfirm(a: Config, b: Config, changes: Change[]) {
  const changed = (x: unknown, y: unknown) => JSON.stringify(x) !== JSON.stringify(y)
  const missing = (x: string[] = [], y: string[] = []) => x.some(v => !y.includes(v))
  const m = a.management, n = b.management, w = a.wireguard, v = b.wireguard
  const remote = w.enabled && m.allow_lans.includes('wg')
  const routes = (c: Config) => c.routes.filter(r => r.enabled).map(r => [r.destination, r.gateway]).sort()
  const ha = (c: Config) => ({ ...c.ha, shared_secret: '', sync_port: 0 })
  return changes.some(({ section }) => {
    switch (section) {
      case 'system': return a.system.hostname !== b.system.hostname || a.system.domain !== b.system.domain
      case 'wan': return changed(a.wans.map(({ name, qos, ...x }) => x), b.wans.map(({ name, qos, ...x }) => x))
      case 'lan': return changed(a.lans.map(({ name, ...x }) => x), b.lans.map(({ name, ...x }) => x))
      case 'alias': case 'rule': return true
      case 'management': return m.https_port !== n.https_port || missing(m.allow_lans, n.allow_lans) ||
        (m.ssh?.enabled && (!n.ssh?.enabled || m.ssh.port !== n.ssh.port || (!m.ssh.keys_only && n.ssh.keys_only)))
      case 'ha': return (a.ha?.enabled || b.ha?.enabled) && changed(ha(a), ha(b))
      case 'route': return changed(routes(a), routes(b))
      case 'vpn': return w.enabled !== v.enabled || w.enabled &&
        (w.address !== v.address || w.listen_port !== v.listen_port || w.private_key !== v.private_key)
      case 'peer': return w.enabled && (w.peers.some(p => {
        if (!p.enabled) return false
        const q = v.peers.find(x => x.id === p.id)
        return !q || changed({ ...p, name: q.name, full_tunnel: q.full_tunnel }, q)
      }) || v.peers.some(p => p.enabled && p.networks?.length && !w.peers.some(x => x.enabled && x.id === p.id)))
      case 'firewall_countries': {
        const x = a.firewall.countries, y = b.firewall.countries
        return remote && y?.enabled && (!x?.enabled || x.mode !== y.mode ||
          (y.mode === 'allow' ? missing(x.codes, y.codes) : missing(y.codes, x.codes)))
      }
      case 'firewall_feeds': {
        const x = a.firewall.threat_feeds, y = b.firewall.threat_feeds
        return remote && y?.enabled && (!x?.enabled || y.malware && !x.malware || y.scanners && !x.scanners ||
          missing(y.custom_lists, x.custom_lists) || missing(x.allowed_ips, y.allowed_ips))
      }
      case 'forward': return b.port_forwards.some(p => {
        const old = a.port_forwards.find(x => x.id === p.id)
        if (!p.enabled || old && !changed({ ...old, name: p.name }, p)) return false
        if (!b.wans.some(x => x.enabled && (p.wan === 'any' || p.wan === x.id))) return false
        const [lo, hi = lo] = p.external_port.split('-').map(Number)
        const hits = (port: number) => lo <= port && port <= hi
        return remote && p.protocol !== 'tcp' && hits(w.listen_port) ||
          p.reflection && p.protocol !== 'udp' && (hits(m.https_port) || m.ssh?.enabled && hits(m.ssh.port))
      })
      default: return false
    }
  })
}

function expire(id: string) {
  if (!confirm || confirm.id !== id) return
  expired = id
  running = confirm.prev
  candidate = confirm.next
  draftID = newID()
  confirm = null
  addEvent('warn', timeoutMessage)
}
const timeoutMessage = 'Changes were not confirmed in time and have been rolled back'

function state(): RouterState {
  const changes = diff(running, candidate)
  return {
    draft_id: draftID, running: clone(running), candidate: clone(candidate), changes, needs_confirm: needsConfirm(running, candidate, changes), version: '2.0.0',
    confirm_seconds: confirmWindow(running, candidate),
    confirm: confirm ? { id: confirm.id, deadline: new Date(confirm.deadline).toISOString(), seconds: confirm.seconds, changes: confirm.changes } : undefined,
  }
}

function commit(changes: Change[]) {
  const id = history[0].id + 1
  history.unshift({ id, time: new Date().toISOString(), summary: changes })
  snapshots.set(id, clone(running))
  draftID = newID()
  candidate = clone(running)
}

// Traffic simulation
const sec: TrafficPoint[] = []
const min: TrafficPoint[] = []
function sim(t: number) {
  const s = t / 1000
  return {
    rx: Math.max(4e6, (58 + 32 * Math.sin(s / 9) + 22 * Math.sin(s / 3.3) + 14 * Math.random() + (Math.sin(s / 40) > 0.6 ? 35 : 0)) * 1e6),
    tx: Math.max(1e6, (13 + 7 * Math.sin(s / 7) + 5 * Math.random()) * 1e6),
  }
}
;(function seed() {
  const now = Date.now()
  for (let i = 300; i > 0; i--) { const t = now - i * 1000; sec.push({ t: Math.floor(t / 1000), ...sim(t) }) }
  for (let i = 1440; i > 0; i--) {
    const t = now - i * 60000
    const h = new Date(t).getHours()
    const day = 0.35 + 0.65 * Math.max(0, Math.sin(((h - 6) / 24) * Math.PI * 2 - 0.3) ** 2) + (h >= 19 && h <= 23 ? 0.6 : 0)
    const v = sim(t)
    min.push({ t: Math.floor(t / 1000), rx: v.rx * day, tx: v.tx * day })
  }
})()
setInterval(() => {
  const now = Date.now()
  sec.push({ t: Math.floor(now / 1000), ...sim(now) })
  if (sec.length > 300) sec.shift()
}, 1000)

let mockInstalled = ''
const mockVendors: Record<string, string> = {
  'macbook-pro': 'Apple', 'iphone': 'Apple', 'ipad': 'Apple', 'living-room-tv': 'LG',
  'nas': 'Synology', 'printer': 'Brother', 'xbox': 'Microsoft', 'pixel-8': 'Google',
  'thermostat': 'Google Nest', 'doorbell': 'Ring', 'office-pc': 'Intel',
  'echo-dot': 'Amazon', 'kitchen-speaker': 'Sonos', 'garage-cam': 'Reolink',
}
const devices: Device[] = ['macbook-pro', 'iphone', 'ipad', 'living-room-tv', 'nas', 'printer', 'xbox', 'pixel-8', 'thermostat', 'doorbell', 'office-pc', 'echo-dot', 'kitchen-speaker', 'garage-cam']
  .map((n, i) => ({
    mac: `3c:22:fb:${(16 + i).toString(16)}:4a:${(32 + i * 7).toString(16).padStart(2, '0')}`,
    ip: n === 'nas' ? '192.168.1.10' : n === 'printer' ? '192.168.1.20' : `192.168.1.${100 + i * 3}`,
    hostname: n, vendor: mockVendors[n] ?? 'Apple', lan: 'lan', state: ([5, 13].includes(i) ? 'offline' : [3, 9].includes(i) ? 'idle' : 'active') as Device['state'],
    online: ![5, 13].includes(i), static: n === 'nas' || n === 'printer',
    ipv6: i % 3 === 0 ? [`2001:db8:4a1:0:${(0x3e00 + i * 17).toString(16)}::${i + 2}`] : [],
    lease_end: Math.floor(Date.now() / 1000) + 3600 * (2 + i % 9),
    // The garage camera joined this morning; the rest have been around for weeks.
    first_seen: Math.floor(Date.now() / 1000) - (n === 'garage-cam' ? 3 * 3600 : (40 + i * 3) * 86400),
    rx_bps: 0, tx_bps: 0, today: { rx: 0, tx: 0 }, week: { rx: 0, tx: 0 }, month: { rx: 0, tx: 0 },
  }))
// Demo usage: a few heavy users, stable per device; live rates wobble.
// Heavy: TVs, consoles, computers; light: sensors and cameras' small uploads.
const weight = (h: string) => /tv|xbox|macbook|office|pixel|iphone|ipad/.test(h) ? 1 : /nas/.test(h) ? 0.5 : 0.08
devices.forEach((d, i) => {
  const n = Math.max(1, Math.round(((d.hostname.length * 7 + i * 13) % 23) * weight(d.hostname)))
  d.today = { rx: n * n * 37 * 2 ** 20, tx: n * 9 * 2 ** 20 }
  d.week = { rx: d.today.rx * 6, tx: d.today.tx * 5 }
  d.month = { rx: d.today.rx * 24, tx: d.today.tx * 21 }
})
// A device's history that adds up to its totals: evenings busy, nights
// quiet, weekends a little busier.
// A WAN's line quality, the same on every refresh: noise comes from a hash
// of the WAN and time. Fiber is steady, cable slows down in the evening and
// had two short outages, LTE is slow and drops a probe now and then.
function mockQuality(id: string, week: boolean): QualityHistory {
  const step = week ? 3600 : 300, n = week ? 168 : 288, now = Date.now() / 1000
  const top = new Date(now * 1000)
  if (week) top.setMinutes(0, 0, 0); else top.setMinutes(Math.floor(top.getMinutes() / 5) * 5, 0, 0)
  const cur = top.getTime() / 1000
  const rnd = (t: number, k: number) => { let x = Math.imul(t ^ (id.charCodeAt(3) * 2654435761), 2246822519) ^ k * 3266489917; x ^= x >>> 15; x = Math.imul(x, 668265263); x ^= x >>> 13; return ((x >>> 0) % 10000) / 10000 }
  const at = (daysAgo: number, hh: number, mm: number) => { const d = new Date(now * 1000); d.setDate(d.getDate() - daysAgo); d.setHours(hh, mm, 0, 0); return d.getTime() / 1000 }
  const before = (t: number) => (t > now ? t - 86400 : t)
  const outages: [number, number][] = id === 'wan2' ? [[before(at(0, 4, 15)), before(at(0, 4, 15)) + 240], [at(3, 19, 40), at(3, 19, 40) + 660]] : []
  const base = id === 'wan1' ? 3.8 : id === 'wan2' ? 11 : 38
  const points: QualityPoint[] = []
  const sum = { sent: 0, lost: 0, lat: 0, jit: 0, max: 0, down: 0 }
  for (let i = n - 1; i >= 0; i--) {
    const t = cur - i * step, end = Math.min(t + step, now)
    const hr = new Date(t * 1000).getHours() + new Date(t * 1000).getMinutes() / 60
    const evening = Math.max(0, 1 - Math.abs(hr - 21) / 3.5) // busiest around 9 PM
    const down = outages.reduce((a, [s, e]) => a + Math.max(0, Math.min(e, end) - Math.max(s, t)), 0)
    const sent = Math.max(0, Math.round((end - t - down) / 5))
    const load = id === 'wan1' ? 0.25 * evening : id === 'wan2' ? 0.55 * evening : 0.2 * evening
    const lat = sent ? Math.round(base * (1 + load + (rnd(t, 1) - 0.5) * (id === 'wan3' ? 0.3 : 0.12)) * 10) / 10 : 0
    const lossRate = id === 'wan1' ? (rnd(t, 2) > 0.985 ? 0.02 : 0) : id === 'wan2' ? (evening > 0.6 && rnd(t, 2) > 0.55 ? 0.012 * evening : 0) : (rnd(t, 2) > 0.92 ? 0.025 : 0)
    const lost = Math.round(sent * lossRate)
    const jit = sent ? Math.round(base * (id === 'wan3' ? 0.22 : 0.08) * (1 + 2 * load) * (0.7 + rnd(t, 3) * 0.6) * 10) / 10 : 0
    const max = sent ? Math.round((lat + jit * (2.5 + rnd(t, 4) * (week ? 4 : 2))) * 10) / 10 : 0
    points.push({ t, latency_ms: lat, max_ms: max, jitter_ms: jit, loss_pct: sent ? Math.round(lost * 10000 / sent) / 100 : 0, down_sec: Math.round(down), probes: sent })
    const ok = sent - lost
    sum.sent += sent; sum.lost += lost; sum.lat += lat * ok; sum.jit += jit * ok; sum.max = Math.max(sum.max, max); sum.down += Math.round(down)
  }
  const ok = sum.sent - sum.lost
  return { step, points, summary: { t: points[0].t, latency_ms: ok ? Math.round(sum.lat / ok * 10) / 10 : 0, max_ms: sum.max, jitter_ms: ok ? Math.round(sum.jit / ok * 10) / 10 : 0, loss_pct: sum.sent ? Math.round(sum.lost * 10000 / sum.sent) / 100 : 0, down_sec: sum.down, probes: sum.sent } }
}

function mockUsage(d: Device): UsageHistory {
  const hw = (h: number) => h < 7 ? 0.15 : h < 17 ? 1 : 2.2
  const dayW = (t: Date) => [0, 6].includes(t.getDay()) ? 1.4 : 1
  const split = (total: number, ws: number[]) => { const s = ws.reduce((a, b) => a + b, 0) || 1; return ws.map(w => Math.round(total * w / s)) }
  const now = new Date(), today = new Date(now.getFullYear(), now.getMonth(), now.getDate())
  const days = Array.from({ length: 30 }, (_, i) => new Date(today.getFullYear(), today.getMonth(), today.getDate() - 29 + i))
  const iso = (t: Date) => `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`
  const val = (k: 'rx' | 'tx') => [...split(d.month[k] - d.week[k], days.slice(0, 23).map(dayW)), ...split(d.week[k] - d.today[k], days.slice(23, 29).map(dayW)), d.today[k]]
  const rx = val('rx'), tx = val('tx')
  const hour0 = new Date(now.getFullYear(), now.getMonth(), now.getDate(), now.getHours()).getTime() / 1000
  const hours = Array.from({ length: 24 }, (_, i) => hour0 - (23 - i) * 3600)
  // Today's hours share today's total; the hours before midnight share
  // their part of yesterday's.
  const hrs = hours.map(t => new Date(t * 1000))
  const isToday = hrs.map(t => t.getDate() === now.getDate() && t.getMonth() === now.getMonth())
  const w = hrs.map((t, i) => hw(t.getHours()) * (isToday[i] && t.getHours() === now.getHours() ? Math.max(0.05, now.getMinutes() / 60) : 1))
  const fullDay = Array.from({ length: 24 }, (_, h) => hw(h)).reduce((a, b) => a + b, 0)
  const hourVals = (k: 'rx' | 'tx', dv: number[]) => {
    const yw = w.map((x, i) => isToday[i] ? 0 : x)
    const t = split(d.today[k], w.map((x, i) => isToday[i] ? x : 0))
    const y = split(dv[28] * yw.reduce((a, b) => a + b, 0) / fullDay, yw)
    return t.map((v, i) => v + y[i])
  }
  const hrx = hourVals('rx', rx), htx = hourVals('tx', tx)
  return {
    hours: hours.map((t, i) => ({ t, rx: hrx[i], tx: htx[i] })),
    days: days.map((t, i) => ({ t: t.getTime() / 1000, date: iso(t), rx: rx[i], tx: tx[i] })),
  }
}
// WANs disconnected by hand, and ones coming back (until when).
const heldWANs = new Set<string>()
const connectingWANs = new Map<string, number>()
// Paused devices: MAC -> end in unix seconds, 0 until resumed.
const paused = new Map<string, number>()
function liveDevices(): Device[] {
  const now = Date.now() / 1000
  for (const [m, until] of paused) if (until && until <= now) paused.delete(m)
  const metaByMAC = new Map((running.devices ?? []).map(m => [m.mac.toLowerCase(), m]))
  return devices.map((d, i) => {
    const n = Math.max(1, Math.round(((d.hostname.length * 7 + i * 13) % 23) * weight(d.hostname)))
    const on = d.online && n > 1 && !paused.has(d.mac)
    const p = paused.has(d.mac) ? { paused: true, paused_until: paused.get(d.mac) || undefined } : {}
    const meta = metaByMAC.get(d.mac.toLowerCase())
    return {
      ...d,
      ...(meta ? { custom_name: meta.name || undefined, category: meta.category || undefined, notes: meta.notes || undefined } : {}),
      ...p,
      rx_bps: on ? n * n * 41e3 * (0.6 + Math.random() * 0.8) : 0,
      tx_bps: on ? n * 9e3 * (0.6 + Math.random() * 0.8) : 0,
    }
  })
}

let staged: { version: string; size: number; uploaded: string; signed: boolean } | null = null
let blocked = 1184
// The log's sources and where IPNova 4.3.0 says they are registered, as in
// novad's dry run.
const logSources: [string, string][] = [['89.248.165.50', 'NL'], ['61.177.172.10', 'CN'], ['162.142.125.10', 'US'], ['45.155.205.33', 'RU'], ['193.32.162.9', 'RO'], ['141.98.11.5', 'LT']]

// What the settings let in from the internet, as novad's gen.InboundAllowed.
function inboundAllowed(): string[] {
  const wans = new Set(running.wans.filter(w => w.enabled).map(w => w.id))
  const out: string[] = []
  if (running.port_forwards.some(p => p.enabled && (p.wan === 'any' || wans.has(p.wan)))) out.push('port_forwards')
  if (running.wireguard?.enabled) out.push('wireguard')
  if (running.upnp?.enabled && wans.has(running.upnp.wan) && running.upnp.lans.length) out.push('upnp')
  if (running.firewall.rules.some(r => r.enabled && r.action === 'pass' && wans.has(r.interface))) out.push('wan_rules')
  return out
}

function threatSizes() {
  const tf = running.firewall.threat_feeds
  if (!tf?.enabled) return { ipv4: 0, ipv6: 0 }
  return {
    ipv4: (tf.malware ? 1380 : 0) + (tf.scanners ? 14820 : 0) + tf.custom_lists.length * 650,
    ipv6: ((tf.malware ? 1 : 0) + (tf.scanners ? 1 : 0) + tf.custom_lists.length) * 42,
  }
}

// Today's drops by hour, as novad's dry run spreads them: busier at night.
function blockedHours(total: number): number[] {
  const now = new Date().getHours()
  const w = Array.from({ length: 24 }, (_, h) => h > now ? 0 : 3 + (h * 7 + 5) % 6 + (h < 6 ? 4 : 0))
  const sum = w.reduce((a, b) => a + b, 0)
  const out = w.map(x => Math.floor(total * x / sum))
  out[now] += total - out.reduce((a, b) => a + b, 0)
  return out.slice(0, now + 1)
}

function status(): Status {
  const last = sec[sec.length - 1]
  blocked += Math.floor(Math.random() * 3)
  const wanRates: Record<string, [number, number]> = { wan1: [last.rx * 0.88, last.tx * 0.85], wan2: [last.rx * 0.12, last.tx * 0.15], wan3: [0, 0] }
  const ips: Record<string, string> = { wan1: '203.0.113.45', wan2: '100.64.12.34', wan3: '192.0.2.10' }
  const balance = running.multiwan.mode === 'balance'
  return {
    system: { hostname: running.system.hostname, version: '2.0.0', uptime_sec: Math.floor((Date.now() - started) / 1000), cpu_pct: Math.round(30 + Math.random() * 60) / 10, cpus: 4, mem_total: 8 * 1024 ** 3, mem_used: 612 * 1024 ** 2, load1: 0.12, temp_c: 41 + Math.random() * 2, conntrack: 1834 + Math.floor(Math.random() * 40), conntrack_max: 262144, kernel: '6.12.48-amd64', dry_run: true },
    wans: running.wans.map(w => {
      const down = heldWANs.has(w.id), connecting = (connectingWANs.get(w.id) ?? 0) > Date.now()
      const live = running.wans.filter(x => x.enabled && !heldWANs.has(x.id))
      const active = w.enabled && !down && (balance || w.priority === Math.min(...live.map(x => x.priority)))
      return {
        id: w.id, name: w.name, type: w.type, ifname: wanIfName(w), enabled: w.enabled,
        state: !w.enabled ? 'disabled' : down ? 'down' : connecting ? 'connecting' : 'up', disconnected: w.enabled && down ? true : undefined,
        active,
        ipv4: down ? '' : ips[w.id] ?? '', ipv6: w.ipv6.enabled ? ['2001:db8:4a1::2/64'] : [],
        latency_ms: down ? 0 : Math.round((w.id === 'wan1' ? 3.8 + Math.random() : w.id === 'wan2' ? 11 + Math.random() * 3 : 38 + Math.random() * 9) * 10) / 10, loss_pct: down ? 100 : 0,
        ...(() => { const h = w.id === 'wan1' ? probe(w.id, 3.8, 1.2) : w.id === 'wan2' ? probe(w.id, 11, 4) : probe(w.id, 38, 10); return { history: h, jitter_ms: jitterOf(h) } })(),
        since: new Date(Date.now() - 18 * 3600e3).toISOString(),
        rx_bps: down ? 0 : balance ? wanRates[w.id]?.[0] ?? 0 : active ? last.rx : w.id === 'wan2' ? 1.2e5 : 2.1e3,
        tx_bps: down ? 0 : balance ? wanRates[w.id]?.[1] ?? 0 : active ? last.tx : w.id === 'wan2' ? 4e4 : 0,
        priority: w.priority, weight: w.weight,
      }
    }),
    lans: running.lans.map(l => ({ id: l.id, name: l.name, ifname: ifName(l), address: l.address, dhcp: l.dhcp.enabled && l.dhcp.mode !== 'relay', dhcp_relay: l.dhcp.enabled && l.dhcp.mode === 'relay', ipv6: l.ipv6.enabled ? ['2001:db8:4a1::1/64'] : [], rx_bps: last.tx, tx_bps: last.rx })),
    firewall: { rules: running.firewall.rules.filter(r => r.enabled).length, port_forwards: running.port_forwards.filter(p => p.enabled).length, blocked, blocked_today: blocked + 2650, blocked_hours: blockedHours(blocked + 2650), threat_ranges: (({ ipv4, ipv6 }) => ipv4 + ipv6)(threatSizes()), offload: running.system.flow_offload },
    qos: { enabled: running.wans.some(w => w.enabled && w.qos.enabled), lines: running.wans.filter(w => w.enabled && w.qos.enabled).map(w => `${w.name} ${w.qos.download_mbps}/${w.qos.upload_mbps} Mbps`) },
    ipv6: { enabled: running.wans.some(w => w.enabled && w.ipv6.enabled), wan: running.wans.find(w => w.ipv6.enabled)?.name ?? '', prefix: ['2001:db8:4a1::/56'] },
    dns: mockDNS(),
    devices: { online: devices.filter(d => d.online).length, total: devices.length },
    confirm: state().confirm, pending_changes: diff(running, candidate).length, multiwan_mode: running.multiwan.mode,
    update_available: undefined,
    update_installed: mockInstalled || undefined,
    health: { level: 'healthy', checks: [{ id: 'internet', level: 'healthy', title: 'Internet connected', detail: `All ${running.wans.filter(w => w.enabled).length} lines up`, page: '/routing/gateways' }] },
  }
}

// Line quality: the last 60 probes per WAN, like the agent keeps.
const probes: Record<string, number[]> = {}
function probe(id: string, base: number, spread: number): number[] {
  const h = (probes[id] ??= Array.from({ length: 60 }, (_, i) => Math.round((base + spread * (Math.sin(i / 5) + 1) / 2 + Math.random() * spread / 3) * 10) / 10))
  h.push(Math.random() < 0.01 ? -1 : Math.round((base + Math.random() * spread) * 10) / 10)
  if (h.length > 60) h.shift()
  return [...h]
}
const jitterOf = (h: number[]) => {
  let sum = 0, n = 0, prev = -1
  for (const v of h) { if (v < 0) continue; if (prev >= 0) { sum += Math.abs(v - prev); n++ } prev = v }
  return n ? Math.round(sum / n * 10) / 10 : 0
}

// About ShieldNova's sizes, as novad's dry run counts them.
function filterStatus() {
  const f = running.dns.filter
  if (!f?.enabled) return undefined
  const rules = (f.malware ? 1202 : 0) + (f.ads ? 141 : 0) + 650 * f.custom_lists.length + f.blocked_domains.length
  return { enabled: true, rules, blocked: 1482, updated: new Date(Date.now() - 3 * 3600e3).toISOString(), top_blocked: [{ domain: 'telemetry.adnetwork.example', count: 412 }] }
}

let mockQueryLog: { on: boolean; until?: string; full_ip: boolean } = { on: false, full_ip: false }

function mockDNS(): Status['dns'] {
  const d = running.dns
  const isp = ['203.0.113.53', '203.0.113.54']
  const filter = filterStatus()
  const recursive = d.recursive?.enabled ? {
    enabled: true, dnssec: d.dnssec, fallback: d.recursive.fallback, healthy: true,
    queries: 4210, secure: 2890, insecure: 1320, bogus: 0, fallbacks: 0, p50_ms: 8.4, p95_ms: 31.2,
  } : undefined
  const doq = d.upstream === 'encrypted' && !!d.doq?.enabled
  const nod = !!d.nod?.enabled
  if (d.upstream !== 'encrypted') return { upstream: d.upstream, servers: d.upstream === 'auto' ? isp : d.servers, isp, dnssec: d.dnssec && !!d.recursive?.enabled, filter, recursive, doq, nod }
  let servers = presetServers(d)
  if (!servers.length) {
    servers = d.encrypted.servers.map(s => {
      const doh = s.startsWith('https://')
      const host = s.replace(/^(tls|https):\/\//, '').replace(/[/:].*$/, '')
      return { proto: doh ? 'doh' : 'dot', host, port: doh ? 443 : 853, path: doh ? '/' + s.split('/').slice(3).join('/') : undefined, state: 'unknown', latency_ms: 0, answers: 0, errors: 0 } as EncryptedServer
    })
  }
  const now = Date.now()
  servers = servers.map((s, i) => ({ ...s, state: 'ok' as const, latency_ms: Math.round((14 + 3 * i + Math.random() * 2) * 10) / 10, answers: Math.round(18342 / (i * 40 + 1)), last_ok: new Date(now - (i * 40 + 2) * 1000).toISOString() }))
  return { upstream: 'encrypted', servers: servers.map(s => s.host), isp, dnssec: d.dnssec && !!d.recursive?.enabled, filter, recursive, doq, nod, encrypted: { state: 'ok' as const, fallback: d.encrypted.fallback, servers, encrypted: 18342, clear: 0, failed: 0 } }
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

export async function mockFetch(method: string, path: string, body: any, version?: string): Promise<Response> {
  await new Promise(r => setTimeout(r, 40 + Math.random() * 60))
  const p = path.split('?')[0]
  const q = new URLSearchParams(path.split('?')[1] ?? '')

  // Accounts: one admin from setup plus a read-only example; two-step is
  // simulated (any 6 digits work in the demo).
  const meOut = () => ({ name: me, role: 'admin', totp: users.find(u => u.name === me)?.totp ?? false, created: users[0]?.created ?? '', ip: '192.168.1.50', since: new Date(Date.now() - 2 * 3600e3 - 14 * 60e3).toISOString() })
  const list = () => users.map(u => ({ name: u.name, role: u.role, totp: u.totp, created: u.created, last_login: u.name === me ? new Date(Date.now() - 2 * 3600e3 - 14 * 60e3).toISOString() : undefined }))
  if (p === '/auth' && method === 'GET') return json(200, { setup_required: !password, authenticated: authed, user: authed ? meOut() : null })
  if (p === '/auth/setup') {
    if ((body?.password ?? '').length < 8) return json(400, { error: 'password must be at least 8 characters' })
    password = body.password; me = (body.username || 'admin').toLowerCase(); authed = true
    users = [{ name: me, role: 'admin', totp: false, created: new Date().toISOString() }, { name: 'helpdesk', role: 'viewer', totp: false, created: new Date().toISOString() }]
    addEvent('success', `Admin account ${me} created`); return json(200, { authenticated: true, user: meOut() })
  }
  if (p === '/auth/login') {
    if (body?.password !== password || (body?.username || 'admin').toLowerCase() !== me) return json(401, { error: 'incorrect username or password' })
    if (users.find(u => u.name === me)?.totp) return json(200, { authenticated: false, code_required: true, ticket: 'demo' })
    authed = true; return json(200, { authenticated: true, user: meOut() })
  }
  if (p === '/auth/login/code') {
    if (!/^\d{6}$|^[a-z0-9]{4}-[a-z0-9]{4}$/.test(body?.code ?? '')) return json(401, { error: 'incorrect or expired code. Sign in again.' })
    authed = true; return json(200, { authenticated: true, user: meOut() })
  }
  if (p === '/auth/logout') { authed = false; return json(200, { authenticated: false }) }
  if (!authed) return json(401, { error: 'Please sign in.' })
  const decision = method === 'POST' && (p === '/v1/confirm' || p === '/v1/revert')
  const edit = method === 'PUT' && p === '/v1/candidate' ||
    method === 'POST' && (['/v1/apply', '/v1/discard', '/v1/system/backup/restore'].includes(p) || /^\/v1\/history\/\d+\/restore$/.test(p))
  if (decision && version !== undefined && version !== confirm?.id)
    return json(409, { error: expired && version === expired ? timeoutMessage : 'This change is no longer pending.' })
  if (decision && confirm && Date.now() >= confirm.deadline) {
    expire(confirm.id)
    return json(400, { error: timeoutMessage })
  }
  if (edit && version !== undefined && version !== draftID)
    return json(409, { error: 'The draft changed. Review the latest changes.' })
  if (edit && confirm) return json(409, { error: 'A change is waiting for confirmation.' })
  if (p.startsWith('/auth/ssh-keys')) {
    if (method === 'POST') {
      const m = /^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) (AAAA[0-9A-Za-z+/=]{20,})(?: (.*))?$/.exec((body?.key ?? '').trim())
      if (!m) return json(400, { error: 'paste one public key, as in a .pub file (it starts with ssh-ed25519, ecdsa-sha2-… or ssh-rsa)' })
      const fp = 'SHA256:' + btoa(m[2].slice(-32)).replace(/=+$/, '').slice(0, 43)
      if (sshKeys.some(k => k.fingerprint === fp)) return json(400, { error: 'this key is already added' })
      sshKeys.push({ type: m[1], fingerprint: fp, comment: m[3] ?? '' })
    }
    if (method === 'DELETE') sshKeys = sshKeys.filter(k => k.fingerprint !== q.get('fingerprint'))
    return json(200, sshKeys)
  }
  if (p === '/auth/tls') {
    if (method === 'PUT') {
      if (!(body?.cert ?? '').includes('BEGIN CERTIFICATE') || !(body?.key ?? '').includes('BEGIN')) {
        return json(400, { error: 'Certificate and private key must be valid PEM.' })
      }
      tlsCert = { ...tlsCert, custom: true, subject: 'gatenova.example.com', issuer: 'Enterprise CA', sans: ['gatenova.example.com'], not_after: new Date(Date.now() + 365 * 86400e3).toISOString() }
    }
    if (method === 'DELETE') {
      tlsCert = { ...tlsCert, custom: false, subject: 'GateNova gatenova', issuer: 'GateNova gatenova', sans: ['gatenova', 'gatenova.lan', 'localhost', '192.168.1.1'], not_after: new Date(Date.now() + 3650 * 86400e3).toISOString() }
    }
    return json(200, tlsCert)
  }
  if (p === '/auth/acme') {
    if (method === 'PUT') {
      acmeCfg = { ...acmeCfg, ...body, has_token: Boolean(body?.token || acmeCfg.has_token) }
    }
    return json(200, acmeCfg)
  }
  if (p === '/auth/acme/renew' && method === 'POST') {
    if (!acmeCfg.enabled || !acmeCfg.domain) return json(400, { error: 'Enable ACME and enter a domain name first.' })
    tlsCert = { ...tlsCert, custom: true, subject: acmeCfg.domain, issuer: "Let's Encrypt", sans: [acmeCfg.domain], not_after: new Date(Date.now() + 90 * 86400e3).toISOString() }
    acmeCfg = { ...acmeCfg, last_error: '' }
    return json(200, { cert: tlsCert, acme: acmeCfg })
  }
  if (p === '/auth/tokens') {
    if (method === 'POST') {
      const name = (body?.name ?? '').trim()
      if (!name) return json(400, { error: 'Token name is required.' })
      const secret = 'gn_' + Array.from(crypto.getRandomValues(new Uint8Array(24)), b => b.toString(16).padStart(2, '0')).join('')
      const item = { id: 'tok_' + Math.random().toString(36).slice(2, 10), name, role: (body?.role === 'admin' ? 'admin' : 'viewer') as 'admin' | 'viewer', prefix: secret.slice(0, 11), owner: me, created: new Date().toISOString() }
      apiTokens.push(item)
      return json(200, { token: secret, item, tokens: apiTokens })
    }
    return json(200, apiTokens)
  }
  if (p.startsWith('/auth/tokens/') && method === 'DELETE') {
    const id = p.slice(13)
    apiTokens = apiTokens.filter(t => t.id !== id)
    return json(200, apiTokens)
  }
  if (p === '/auth/audit' && method === 'GET') {
    const query = (q.get('q') ?? '').toLowerCase()
    const rows = [
      { time: new Date(Date.now() - 120e3).toISOString(), user: me, role: 'admin', ip: '192.168.1.103', via: 'web', action: 'login', outcome: 'ok' },
      { time: new Date(Date.now() - 3600e3).toISOString(), user: me, role: 'admin', ip: '192.168.1.103', via: 'web', action: 'config_apply', outcome: 'ok' },
      { time: new Date(Date.now() - 7200e3).toISOString(), user: 'unknown', ip: '192.168.1.188', via: 'web', action: 'login', outcome: 'denied', detail: 'incorrect username or password' },
    ]
    const list = query ? rows.filter(r => JSON.stringify(r).toLowerCase().includes(query)) : rows
    return json(200, q.get('meta') === '1' ? { entries: list, unsaved: '' } : list)
  }
  if (p === '/v1/system/backup/export' && method === 'POST') {
    const pass = body?.passphrase ?? ''
    if (pass && pass.length < 8) return json(400, { error: 'Passphrase must be at least 8 characters.' })
    const encrypted = Boolean(pass)
    const data = encrypted
      ? JSON.stringify({ gatenova_backup: 1, demo_pass: pass, payload: running }, null, 2) + '\n'
      : JSON.stringify(running, null, 2) + '\n'
    return json(200, { filename: `gatenova-${running.system.hostname}-${new Date().toISOString().slice(0, 10)}.${encrypted ? 'gnbackup' : 'json'}`, encrypted, data })
  }
  if (p === '/v1/system/backup/preview' && method === 'POST') {
    const raw = JSON.parse(body?.data ?? '{}')
    let cfg: Config
    let encrypted = false
    if (raw.gatenova_backup) {
      encrypted = true
      if (!body?.passphrase) return json(200, { encrypted: true, need_passphrase: true })
      if (body.passphrase !== raw.demo_pass) return json(400, { error: 'Incorrect passphrase or corrupted backup file.' })
      cfg = raw.payload as Config
    } else {
      cfg = raw as Config
    }
    const ch = diff(running, cfg)
    return json(200, { encrypted, valid: true, hostname: cfg.system?.hostname ?? '', wans: cfg.wans?.length ?? 0, lans: cfg.lans?.length ?? 0, changes: ch, needs_confirm: needsConfirm(running, cfg, ch) })
  }
  if (p === '/v1/system/backup/restore' && method === 'POST') {
    const raw = JSON.parse(body?.data ?? '{}')
    const cfg = raw.gatenova_backup ? raw.payload as Config : raw as Config
    draftID = newID(); candidate = clone(cfg)
    return json(200, state())
  }
  if (p === '/auth/password') {
    if (body?.current !== password) return json(400, { error: 'Current password is incorrect.' })
    if ((body?.new ?? '').length < 8) return json(400, { error: 'password must be at least 8 characters' })
    password = body.new; return json(200, { authenticated: true, user: meOut() })
  }
  if (p === '/auth/totp/start') return json(200, { secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', uri: `otpauth://totp/GateNova:${me}@demo?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=GateNova` })
  if (p === '/auth/totp/enable') {
    if (!/^\d{6}$/.test(body?.code ?? '')) return json(400, { error: 'incorrect or expired code' })
    users.find(u => u.name === me)!.totp = true
    return json(200, { recovery: Array.from({ length: 10 }, (_, i) => `k7f${i}-9qz${i}`) })
  }
  if (p === '/auth/totp/disable') {
    if (body?.password !== password) return json(400, { error: 'Current password is incorrect.' })
    users.find(u => u.name === me)!.totp = false; return json(200, { authenticated: true, user: meOut() })
  }
  if (p === '/auth/users' && method === 'GET') return json(200, list())
  if (p === '/auth/users' && method === 'POST') {
    const n = (body?.username ?? '').toLowerCase()
    if (!/^[a-z][a-z0-9._-]{0,31}$/.test(n)) return json(400, { error: 'usernames use lowercase letters, digits, dots, dashes and underscores, starting with a letter' })
    if (users.some(u => u.name === n)) return json(400, { error: 'that username is taken' })
    users.push({ name: n, role: body.role, totp: false, created: new Date().toISOString() }); return json(200, list())
  }
  if (p.startsWith('/auth/users/')) {
    const n = decodeURIComponent(p.slice(12)), u = users.find(x => x.name === n)
    if (!u) return json(404, { error: 'no such user' })
    if (method === 'DELETE') { users = users.filter(x => x !== u); return json(200, list()) }
    if (body?.role) u.role = body.role
    if (body?.reset_totp) u.totp = false
    return json(200, list())
  }


  switch (`${method} ${p}`) {
    case 'POST /v1/diag/capture': {
      const ifc = (body?.interface as string) || 'br-lan'
      const pcap = btoa('\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00')
      return json(200, {
        interface: ifc, count: 3, filename: `gatenova-${ifc}-demo.pcap`, pcap,
        packets: [
          { time: '12:00:01.104', proto: 'TCP', src: '192.168.1.103:52344', dst: '1.1.1.1:443', length: 74, info: 'SYN' },
          { time: '12:00:01.108', proto: 'TCP', src: '1.1.1.1:443', dst: '192.168.1.103:52344', length: 74, info: 'SYN,ACK' },
          { time: '12:00:01.115', proto: 'UDP', src: '192.168.1.103:54120', dst: '192.168.1.1:53', length: 68, info: 'len=34' },
        ],
      })
    }
    case 'GET /v1/state': return json(200, state())
    case 'POST /v1/dns/filter/refresh': return json(200, filterStatus() ?? { enabled: false, rules: 0, blocked: 0 })
    case 'POST /v1/dns/filter/why': {
      const name = String((body as { name?: string })?.name ?? '').trim().toLowerCase()
      const blocked = name.includes('ads.') || name.includes('track')
      return json(200, { enabled: !!running.dns.filter?.enabled, blocked, blocked_by: blocked ? ['ShieldNova'] : [], allowed_by: [] })
    }
    case 'GET /v1/dns/nod': return json(200, {
      on: !!running.dns.nod?.enabled,
      state: { learning: false, total: running.dns.nod?.enabled ? 1 : 0 },
      domains: running.dns.nod?.enabled ? [{ time: new Date().toISOString(), domain: 'freshapp.example', name: 'api.freshapp.example', client: '192.168.1.x', type: 'HTTPS' }] : [],
    })
    case 'GET /v1/dns/querylog': {
      if (!mockQueryLog.on || (mockQueryLog.until && Date.now() > Date.parse(mockQueryLog.until))) {
        mockQueryLog = { on: false, full_ip: false }
        return json(200, { state: { on: false, full_ip: false, count: 0 }, entries: [] })
      }
      return json(200, {
        state: { on: true, until: mockQueryLog.until, full_ip: mockQueryLog.full_ip, count: 1 },
        entries: [{ time: new Date().toISOString(), client: mockQueryLog.full_ip ? '192.168.1.103' : '192.168.1.x', proto: 'udp', name: 'example.com', type: 'A', rcode: 'NOERROR', source: 'cache', ms: 0.4, filtered: false }],
      })
    }
    case 'POST /v1/dns/querylog': {
      const q = (body as { minutes?: number; full_ip?: boolean }) ?? {}
      const until = new Date(Date.now() + (q.minutes ?? 15) * 60_000).toISOString()
      mockQueryLog = { on: true, until, full_ip: !!q.full_ip }
      return json(200, {
        state: { on: true, until, full_ip: !!q.full_ip, count: 1 },
        entries: [{ time: new Date().toISOString(), client: q.full_ip ? '192.168.1.103' : '192.168.1.x', proto: 'udp', name: 'example.com', type: 'A', rcode: 'NOERROR', source: 'cache', ms: 0.4, filtered: false }],
      })
    }
    case 'DELETE /v1/dns/querylog': mockQueryLog = { on: false, full_ip: false }; return json(200, { ok: true })
    case 'POST /v1/dns/cache/clear': return json(200, { ok: true })
    case 'PUT /v1/candidate': {
      const c = body as Config
      const errs = []
      for (const [i, l] of c.lans.entries()) if (!/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(l.address)) errs.push({ path: `lans[${i}].address`, message: 'Enter the LAN address with prefix, e.g. 192.168.1.1/24' })
      for (const [i, l] of c.lans.entries()) {
        if (l.vlan !== undefined && l.vlan !== 0 && (l.vlan < 1 || l.vlan > 4094)) errs.push({ path: `lans[${i}].vlan`, message: 'VLAN ID must be between 1 and 4094' })
        if (l.vlan && !l.parent) errs.push({ path: `lans[${i}].parent`, message: 'Choose the port that carries this VLAN' })
        if (!l.vlan && !l.devices.length) errs.push({ path: `lans[${i}].devices`, message: 'Select at least one interface' })
        if (i === 0 && (l.role === 'guest' || l.role === 'iot')) errs.push({ path: `lans[${i}].role`, message: 'The first LAN always reaches the web UI, so it cannot be a guest or IoT network' })
      }
      for (const [i, w] of c.wans.entries()) {
        if (!w.name.trim()) errs.push({ path: `wans[${i}].name`, message: 'Name is required' })
        const t = wanTag(w)
        if (t < 0 || t > 4094) errs.push({ path: `wans[${i}].${w.type === 'pppoe' ? 'pppoe.vlan' : 'vlan'}`, message: 'VLAN must be between 1 and 4094' })
      }
      if (c.iptv?.enabled) {
        const tv = c.iptv, line = c.wans.find(w => w.id === tv.wan)
        if (!line) errs.push({ path: 'iptv.wan', message: 'Choose the line that carries IPTV' })
        if (!tv.vlan || tv.vlan < 1 || tv.vlan > 4094) errs.push({ path: 'iptv.vlan', message: "Enter the provider's TV VLAN (1–4094)" })
        else if (line && wanTag(line) === tv.vlan) errs.push({ path: 'iptv.vlan', message: `${line.name} already uses VLAN ${tv.vlan}` })
        const owner = c.wans.find(w => w.device === tv.port)?.name ?? c.lans.find(l => l.devices.includes(tv.port ?? ''))?.name
        if (!tv.port) errs.push({ path: 'iptv.port', message: 'Choose the port for the set-top box' })
        else if (owner) errs.push({ path: 'iptv.port', message: `This port is used by ${owner}` })
      }
      for (const [i, f] of c.port_forwards.entries()) if (!/^\d+(-\d+)?$/.test(f.external_port)) errs.push({ path: `port_forwards[${i}].external_port`, message: 'Invalid external port' })
      if (errs.length) return json(422, { error: 'Some settings need attention.', fields: errs })
      draftID = newID(); candidate = clone(c); return json(200, state())
    }
    case 'POST /v1/discard': draftID = newID(); candidate = clone(running); return json(200, state())
    case 'POST /v1/apply': {
      if (confirm) return json(409, { error: 'a previous change is waiting for confirmation' })
      const changes = diff(running, candidate)
      if (!changes.length) return json(409, { error: 'nothing to apply' })
      const reloaded = [...new Set(changes.map(c => ({ wan: 'interfaces', lan: 'interfaces', rule: 'firewall', alias: 'firewall', forward: 'firewall', dns: 'dns', device: '', multiwan: 'firewall', management: 'firewall', system: 'firewall' } as Record<string, string>)[c.section] ?? 'firewall').filter(Boolean))]
      if (needsConfirm(running, candidate, changes)) {
        const secs = confirmWindow(running, candidate)
        const prev = running
        running = clone(candidate)
        draftID = newID()
        expired = ''
        const id = newID()
        confirm = { id, deadline: Date.now() + secs * 1000, seconds: secs, prev, next: clone(candidate), changes,
          timer: window.setTimeout(() => expire(id), secs * 1000) }
        addEvent('info', `Applied ${changes.length} change(s); waiting for confirmation`)
        return json(200, { changes, reloaded, confirm: state().confirm, duration: '38ms' })
      }
      running = clone(candidate); commit(changes); addEvent('success', `Applied ${changes.length} change(s)`)
      return json(200, { changes, reloaded, duration: '24ms' })
    }
    case 'POST /v1/confirm': {
      if (!confirm) return json(400, { error: 'nothing is waiting for confirmation' })
      clearTimeout(confirm.timer); const ch = confirm.changes; confirm = null; commit(ch); addEvent('success', 'Changes confirmed')
      return json(200, state())
    }
    case 'POST /v1/revert': {
      if (!confirm) return json(400, { error: 'nothing is waiting for confirmation' })
      clearTimeout(confirm.timer); draftID = newID(); running = confirm.prev; candidate = confirm.next; confirm = null; addEvent('warn', 'Changes reverted')
      return json(200, state())
    }
    case 'GET /v1/history': return json(200, history)
    case 'GET /v1/status': return json(200, status())
    case 'GET /v1/traffic': {
      const w = q.get('window') ?? '5m'
      return json(200, w === '1m' ? sec.slice(-60) : w === '1h' ? min.slice(-60) : w === '24h' ? min : sec)
    }
    case 'GET /v1/status/wan-quality': {
      const id = q.get('wan') ?? ''
      if (!running.wans.some(w => w.id === id)) return json(404, { error: `no WAN "${id}"` })
      return json(200, mockQuality(id, q.get('range') === '7d'))
    }
    case 'GET /v1/devices': return json(200, liveDevices())
    case 'POST /v1/devices/pause': {
      const b = (body ?? {}) as { mac: string; minutes?: number; until?: string }
      const d = devices.find(x => x.mac === b.mac?.toLowerCase())
      if (!d) return json(400, { error: 'enter the device\'s MAC address' })
      let until = 0
      if (b.until === 'morning') { const m = new Date(); m.setHours(7, 0, 0, 0); if (m.getTime() <= Date.now()) m.setDate(m.getDate() + 1); until = Math.floor(m.getTime() / 1000) }
      else if (b.minutes) until = Math.floor(Date.now() / 1000) + b.minutes * 60
      paused.set(d.mac, until)
      addEvent('info', `Internet paused for ${d.hostname || d.ip} ${until ? 'until ' + new Date(until * 1000).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }) : 'until resumed'} by admin`)
      return json(200, { paused: true, paused_until: until })
    }
    case 'POST /v1/devices/wake': {
      const b = (body ?? {}) as { mac: string; lan?: string }
      const d = devices.find(x => x.mac === b.mac?.toLowerCase())
      const lan = running.lans.find(l => l.id === (b.lan || d?.lan))
      if (!lan) return json(400, { error: 'GateNova has not seen this device: choose the network it is on' })
      addEvent('info', `Wake-up sent to ${d?.hostname || d?.ip || b.mac} on ${lan.name} by admin`)
      return json(200, { ok: true, lan: lan.id })
    }
    case 'POST /v1/wans/wan1/disconnect': case 'POST /v1/wans/wan2/disconnect': case 'POST /v1/wans/wan3/disconnect':
    case 'POST /v1/wans/wan1/connect': case 'POST /v1/wans/wan2/connect': case 'POST /v1/wans/wan3/connect':
    case 'POST /v1/wans/wan1/reconnect': case 'POST /v1/wans/wan2/reconnect': case 'POST /v1/wans/wan3/reconnect': {
      const [, , , id, action] = path.split('/')
      const w = running.wans.find(x => x.id === id)
      if (!w || !w.enabled) return json(400, { error: `no WAN "${id}"` })
      if (action === 'disconnect') { heldWANs.add(id); addEvent('info', `${w.name} disconnected by admin${running.wans.filter(x => x.enabled).length > 1 ? '; traffic moved to the remaining lines' : ''}`) }
      else if (action === 'reconnect' && !heldWANs.has(id) && w.type === 'static') return json(400, { error: 'a line with a fixed address has nothing to renew; disconnect and connect it instead' })
      else { heldWANs.delete(id); connectingWANs.set(id, Date.now() + 4000); addEvent('info', `${w.name} ${action === 'connect' ? 'connecting' : 'reconnecting'} by admin`) }
      return json(200, { ok: true })
    }
    case 'POST /v1/devices/resume': {
      const b = (body ?? {}) as { mac: string }
      const d = devices.find(x => x.mac === b.mac?.toLowerCase())
      if (d && paused.delete(d.mac)) addEvent('info', `Internet resumed for ${d.hostname || d.ip} by admin`)
      return json(200, { paused: false })
    }
    case 'GET /v1/devices/usage': {
      const d = devices.find(x => x.mac === (q.get('mac') ?? '').toLowerCase()) ?? devices.find(x => x.ip === q.get('ip'))
      if (!d) return json(200, { hours: [], days: [] })
      return json(200, mockUsage(d))
    }
    case 'GET /v1/devices/dns': {
      const mac = (q.get('mac') ?? '').toLowerCase()
      const idx = devices.findIndex(x => x.mac.toLowerCase() === mac)
      if (idx < 0) return json(200, { available: false, reason: 'Device not found on the current network.', filtering_enabled: !!running.dns.filter?.enabled, queries: 0, blocked: 0, blocked_cname: 0, blocked_group: 0, top_blocked: [], partial_coverage: false, notes: [] })
      const d = devices[idx]
      const lanCfg = running.lans.find(l => l.id === d.lan)
      const filtering = !!running.dns.filter?.enabled
      const notes: string[] = []
      if ((d.ipv6?.length ?? 0) > 0 || lanCfg?.ipv6.enabled) {
        notes.push('IPv6 DNS queries are grouped per /64 prefix and cannot be attributed to a single device.')
      }
      if ((lanCfg?.dhcp.dns?.length ?? 0) > 0) {
        notes.push('This network distributes custom DHCP DNS servers, so this device may bypass GateNova DNS.')
      }
      const queries = 84 + idx * 37
      const blocked = filtering ? 6 + idx * 3 : 0
      const top_blocked = filtering ? [
        { name: 'metrics.ads.example', count: 4 + idx },
        { name: 'telemetry.tracker.example', count: 2 + Math.floor(idx / 2) },
      ] : []
      return json(200, {
        available: true,
        filtering_enabled: filtering,
        client_ip: d.ip,
        group: (running.dns.groups ?? []).some(g => g.lan === d.lan) ? d.lan : '',
        since: new Date(started).toISOString(),
        last_seen: new Date(Date.now() - (idx + 1) * 60e3).toISOString(),
        queries,
        blocked,
        blocked_cname: filtering ? Math.max(1, Math.floor(blocked / 4)) : 0,
        blocked_group: 0,
        top_blocked,
        partial_coverage: notes.length > 0,
        notes,
      })
    }
    case 'GET /v1/events': return json(200, events.slice(0, Number(q.get('limit') ?? 50)))
    case 'POST /v1/events/clear': events = []; return json(200, { ok: true })
    case 'GET /v1/nics': return json(200, [
      { name: 'enp1s0', mac: '00:e0:4c:68:01:a1', driver: 'igc', carrier: true, speed_mbps: 2500 },
      { name: 'enp2s0', mac: '00:e0:4c:68:01:a2', driver: 'igc', carrier: true, speed_mbps: 2500 },
      { name: 'enp3s0', mac: '00:e0:4c:68:01:a3', driver: 'igc', carrier: true, speed_mbps: 2500 },
      { name: 'enp4s0', mac: '00:e0:4c:68:01:a4', driver: 'igc', carrier: true, speed_mbps: 1000 },
      { name: 'enp5s0', mac: '00:e0:4c:68:01:a5', driver: 'igc', carrier: true, speed_mbps: 1000 },
      { name: 'enp6s0', mac: '00:e0:4c:68:01:a6', driver: 'igc', carrier: false, speed_mbps: 0 },
    ])
    case 'GET /v1/wireguard': {
      const wg = running.wireguard
      const first = wg.peers.find(p => p.enabled)
      return json(200, { enabled: wg.enabled, public_key: wg.public_key, listen_port: wg.listen_port,
        peers: wg.enabled && first ? [{ public_key: first.public_key, endpoint: '198.51.100.7:40312', handshake: Math.floor(Date.now() / 1000) - 42, rx: 3 << 20, tx: 48 << 20 }] : [] })
    }
    case 'POST /v1/notify/test': {
      const n = body as Config['notify']
      const out = [...(n.email.enabled ? [{ channel: 'Email', ok: false, error: 'The demo cannot send email.' }] : []),
        ...n.webhooks.filter(w => w.enabled).map(w => ({ channel: w.name, ok: true, error: '' }))]
      return json(200, out)
    }
    case 'GET /v1/upnp': return json(200, running.upnp.enabled ? [{ protocol: 'UDP', external_port: 3074, target: '192.168.1.118:3074', description: 'Xbox', expires: 0 }] : [])
    case 'GET /v1/ddns': return json(200, running.ddns.map(d => ({ id: d.id, ip: d.wan === 'wan1' ? '203.0.113.45' : '', updated: d.wan === 'wan1' ? Math.floor(Date.now() / 1000) - 3600 : 0, checked: Math.floor(Date.now() / 1000) - 30,
      error: d.wan === 'wan2' ? 'The WAN address 100.64.12.34 is shared by your ISP (carrier-grade NAT), so the internet cannot reach GateNova by any name. Ask your ISP for a public IPv4 address.' : '' })))
    case 'POST /v1/wireguard/keys': return json(200, { private_key: fakeKey(), public_key: fakeKey(), preshared_key: fakeKey() })
    case 'GET /v1/exposure': {
      const forwards = running.port_forwards.filter(f => f.enabled).map(f => ({ name: f.name, wan: f.wan === 'any' ? 'All WANs' : running.wans.find(w => w.id === f.wan)?.name ?? f.wan, protocol: f.protocol.toUpperCase(), port: f.external_port, target: f.internal_ip + (f.internal_port ? ':' + f.internal_port : ''), source: f.source }))
      const wan_rules = running.firewall.rules.filter(r => r.enabled && r.action === 'pass' && running.wans.some(w => w.id === r.interface)).map(r => ({ id: r.id, wan: running.wans.find(w => w.id === r.interface)!.name, description: r.description, protocol: r.protocol, destination: r.destination, port: r.dest_port }))
      const n = forwards.length + wan_rules.length
      return json(200, { forwards, wan_rules, listening: [
        { proto: 'TCP', port: 53, addr: '0.0.0.0', service: 'DNS', from_wan: false }, { proto: 'UDP', port: 53, addr: '0.0.0.0', service: 'DNS', from_wan: false },
        { proto: 'UDP', port: 67, addr: '0.0.0.0', service: 'DHCP server', from_wan: false }, { proto: 'TCP', port: 443, addr: '::', service: 'Web UI', from_wan: false },
        { proto: 'TCP', port: 80, addr: '::', service: 'Web UI (redirect)', from_wan: false } ],
        summary: n === 0 ? 'Nothing behind GateNova is reachable from the internet.' : n === 1 ? '1 item is reachable from the internet.' : `${n} items are reachable from the internet.` })
    }
    case 'POST /v1/diag/ping': {
      const h = body?.host || '1.1.1.1', n = body?.count || 4
      let out = `PING ${h} 56(84) bytes of data.\n`
      for (let i = 1; i <= n; i++) out += `64 bytes from ${h}: icmp_seq=${i} ttl=57 time=${(3.6 + Math.random()).toFixed(2)} ms\n`
      out += `\n--- ${h} ping statistics ---\n${n} packets transmitted, ${n} received, 0% packet loss\nrtt min/avg/max/mdev = 3.61/4.02/4.55/0.31 ms\n`
      await new Promise(r => setTimeout(r, 600)); return json(200, { output: out })
    }
    case 'POST /v1/diag/traceroute': await new Promise(r => setTimeout(r, 900)); return json(200, { output: ` 1?: [LOCALHOST]                      pmtu 1500\n 1:  203.0.113.1                                           1.204ms\n 2:  198.51.100.17                                         2.512ms\n 3:  ${body?.host}                                        3.877ms reached\n     Resume: pmtu 1500 hops 3 back 3\n` })
    case 'POST /v1/diag/lookup': return json(200, { server: '127.0.0.1', addrs: ['93.184.215.14', '2606:2800:21f:cb07:6820:80da:af6b:8b2c'], time_ms: 11.4 })
    case 'GET /v1/diag/states': return json(200, { total: 1834, rows: devices.filter(d => d.online).flatMap((d, i) => [
      { proto: 'tcp', state: 'ESTABLISHED', src: d.ip, dst: ['142.250.72.14', '17.253.144.10', '151.101.1.69', '104.16.132.229'][i % 4], sport: String(50000 + i * 37), dport: '443', nat: 'via 203.0.113.45', ttl: 431000 },
      { proto: 'udp', state: '', src: d.ip, dst: '192.168.1.1', sport: String(40000 + i * 11), dport: '53', ttl: 28 } ]) })
    case 'POST /v1/diag/states/kill': return json(200, { ok: true, deleted: 1 })
    case 'GET /v1/diag/neighbors': return json(200, devices.map(d => ({ ip: d.ip, mac: d.mac, dev: 'br-lan', state: d.online ? 'REACHABLE' : 'STALE' })))
    case 'GET /v1/diag/routes': return json(200, { output: '# IPv4 routes (all tables)\ndefault via 203.0.113.1 dev enp1s0 table 101 proto dhcp src 203.0.113.45 metric 1024\ndefault dev ppp-wan2 table 102 scope link\ndefault via 192.0.2.1 dev enp5s0 table 103 proto static onlink\n192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1\n203.0.113.0/24 dev enp1s0 proto kernel scope link src 203.0.113.45\n\n# IPv4 policy rules\n0:\tfrom all lookup local\n50:\tfrom all lookup main suppress_prefixlength 0\n101:\tfrom all fwmark 0x1/0xff lookup 101\n102:\tfrom all fwmark 0x2/0xff lookup 102\n103:\tfrom all fwmark 0x3/0xff lookup 103\n32766:\tfrom all lookup main\n40000:\tfrom all lookup 101\n' })
    case 'GET /v1/firewall/log': {
      const demoRules = ['default-drop', 'wan-spoofed', 'r-block-telnet', 'default-drop', 'wan-private', 'guest-isolated']
      const sample = Array.from({ length: 12 }, (_, i) => {
        const rule = demoRules[i % demoRules.length]
        const isLan = rule === 'r-block-telnet' || rule === 'guest-isolated'
        return {
          time: new Date(Date.now() - i * 137e3).toISOString(),
          rule,
          action: 'block' as const,
          in: isLan ? 'br-lan' : 'enp1s0',
          out: isLan ? (rule === 'guest-isolated' ? 'vl-guest' : 'enp1s0') : '',
          src: isLan ? `192.168.1.${100 + (i * 7) % 40}` : (rule === 'wan-spoofed' ? '192.168.1.55' : rule === 'wan-private' ? '10.0.0.138' : logSources[i % logSources.length][0]),
          dst: isLan ? (rule === 'guest-isolated' ? '10.30.0.14' : `198.51.100.${20 + i}`) : '203.0.113.45',
          proto: i % 4 === 0 ? 'UDP' : 'TCP',
          sport: String(40000 + i * 13),
          dport: rule === 'r-block-telnet' ? '23' : [445, 22, 3389, 8080][i % 4].toString(),
        }
      }).filter(r => !fwLogClearedAt || new Date(r.time).getTime() >= fwLogClearedAt)
      if (q.get('countries') === '1') {
        const cc = (a: string) => logSources.find(s => s[0] === a)?.[1]
        return json(200, sample.map(r => ({ ...r, src_cc: cc(r.src), dst_cc: cc(r.dst) })))
      }
      return json(200, sample)
    }
    case 'POST /v1/firewall/log/clear': fwLogClearedAt = Date.now(); return json(200, { ok: true })
    case 'GET /v1/firewall/stats': {
      const rules: Record<string, { packets: number; bytes: number }> = {}
      const forwards: Record<string, { packets: number; bytes: number }> = {}
      const system: Record<string, { packets: number; bytes: number }> = {}
      if (!fwStatsReset) {
        system['anti-lockout'] = { packets: 2840, bytes: 3_420_000 }
        system['essential'] = { packets: 19420, bytes: 1_980_000 }
        system['wan-guard-core'] = { packets: 312, bytes: 22480 }
        running.wans.filter(w => w.enabled).forEach((w, i) => {
          if (!w.allow_private) system['wan-private:' + w.id] = { packets: Math.floor(170 / (i + 1)), bytes: Math.floor(13120 / (i + 1)) }
          system['default-drop:' + w.id] = { packets: Math.floor(1420 / (i + 1)), bytes: Math.floor(108400 / (i + 1)) }
        })
        running.lans.forEach((l, i) => {
          if (l.role === 'trusted' || l.role === 'guest' || l.role === 'iot') {
            system['policy:' + l.id] = { packets: Math.floor(48200 / (i + 1)), bytes: Math.floor(64_200_000 / (i + 1)) }
          }
          if (l.role === 'trusted') system['guest-iso:' + l.id] = { packets: 14, bytes: 840 }
          else system['default-drop:' + l.id] = { packets: 28 * (i + 1), bytes: 1960 * (i + 1) }
        })
        if (running.wireguard.enabled) {
          system['policy:wg'] = { packets: 6420, bytes: 8_140_000 }
          system['guest-iso:wg'] = { packets: 2, bytes: 120 }
        }
        running.firewall.rules.forEach((r, i) => { if (r.enabled) rules[r.id] = { packets: (i + 1) * 42, bytes: (i + 1) * 18400 } })
        running.port_forwards.forEach((pf, i) => { if (pf.enabled) forwards[pf.id] = { packets: (i + 1) * 310, bytes: (i + 1) * 392000 } })
      }
      // The demo's time zone is the browser's, so local time is GateNova time.
      const now = new Date(), day = now.getDay(), m = now.getHours() * 60 + now.getMinutes()
      const days = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], hm = (s: string) => Number(s.slice(0, 2)) * 60 + Number(s.slice(3))
      const schedules: Record<string, boolean> = {}
      running.firewall.rules.forEach(r => {
        if (!r.enabled || !r.schedule) return
        const s = r.schedule, on = (d: number) => !s.days?.length || s.days.includes(days[(d + 7) % 7])
        const a = hm(s.start), b = hm(s.end)
        schedules[r.id] = a < b ? on(day) && m >= a && m < b : (on(day) && m >= a) || (on(day - 1) && m < b)
      })
      return json(200, {
        rules,
        forwards,
        system,
        schedules,
        wan_guard: fwStatsReset ? { packets: 0, bytes: 0 } : { packets: 482, bytes: 35600 },
        default_drop: fwStatsReset ? { packets: 0, bytes: 0 } : { packets: 1420, bytes: 108400 },
      })
    }
    case 'POST /v1/firewall/stats/reset': fwStatsReset = true; addEvent('info', 'Firewall rule counters reset'); return json(200, { ok: true })
    case 'POST /v1/firewall/test': {
      const ifc = String(body?.interface ?? 'lan')
      const port = Number(body?.dest_port ?? 0)
      if (ifc.startsWith('wan') && port === 8443) {
        return json(200, { verdict: 'pass', matched_by: 'Port forward: NAS HTTPS', rule_id: 'pf-nas', detail: 'Matched port forward "NAS HTTPS" redirecting to 192.168.1.10:443.', evaluated: 0 })
      }
      if (ifc.startsWith('wan')) {
        return json(200, { verdict: 'block', matched_by: 'Default deny', detail: 'No rule matched; unmatched traffic is blocked by default.', evaluated: 0 })
      }
      if (port === 23) {
        return json(200, { verdict: 'block', matched_by: 'Block outbound Telnet', rule_id: 'r-block-telnet', detail: 'Matched user rule #1 on lan.', evaluated: 1 })
      }
      return json(200, { verdict: 'pass', matched_by: 'Trusted network policy', detail: 'Trusted networks allow all traffic no rule matched.', evaluated: 1 })
    }
    case 'GET /v1/firewall/feeds':
    case 'POST /v1/firewall/feeds/refresh': {
      const tf = running.firewall.threat_feeds
      if (!tf?.enabled) return json(200, { enabled: false, ipv4: 0, ipv6: 0, blocked: 0 })
      return json(200, { enabled: true, ...threatSizes(), blocked: 86, updated: new Date().toISOString() })
    }
    case 'GET /v1/firewall/countries':
    case 'POST /v1/firewall/countries/refresh': {
      const cb = running.firewall.countries
      const on = !!cb?.enabled && cb.codes.length > 0
      const base = { available: mockCountries, version: '4.4.0', date: '2026-12-22T16:45:20Z', online: false, blocked: 0, ipv4: 0, ipv6: 0, inbound: inboundAllowed() }
      if (!on) return json(200, { ...base, enabled: false })
      const size = (c: string) => mockCountrySizes[c] ?? 180 + (c.charCodeAt(0) * 7 + c.charCodeAt(1)) % 400
      const ipv4 = cb.codes.reduce((n, c) => n + size(c), 0)
      const ipv6 = Math.round(ipv4 * 0.38)
      return json(200, { ...base, enabled: true, online: cb.update, ipv4, ipv6, blocked: 64, checked: cb.update ? new Date().toISOString() : undefined })
    }
    case 'GET /v1/ha/status':
    case 'POST /v1/ha/sync':
    case 'POST /v1/ha/failover':
    case 'POST /v1/ha/resume': {
      const ha = running.ha
      if (!ha?.enabled) return json(200, { enabled: false, role: 'primary', vrrp_state: 'disabled', virtual_router_id: 51, priority: 120, peer_address: '', peer_reachable: false, in_sync: false, virtual_ips: [] })
      if (method === 'POST' && p === '/v1/ha/failover') {
        if (mockHAPaused || !mockHAMaster) return json(409, { error: 'this node is not MASTER, so there is nothing to hand over' })
        mockHAPaused = true
        addEvent('warn', 'High Availability: virtual IPs handed to the peer node; this node is paused')
      } else if (method === 'POST' && p === '/v1/ha/resume') {
        if (!mockHAPaused) return json(409, { error: 'this node is not paused' })
        mockHAPaused = false
        mockHAMaster = ha.preempt && ha.role === 'primary'
        addEvent('info', 'High Availability: VRRP resumed on this node')
      } else if (method === 'POST' && p === '/v1/ha/sync') {
        addEvent('success', 'High Availability settings sent to the standby node')
      }
      const state = mockHAPaused ? 'maintenance' : mockHAMaster ? 'master' : 'backup'
      return json(200, {
        enabled: true, role: ha.role, vrrp_state: state, maintenance: mockHAPaused,
        virtual_router_id: ha.virtual_router_id, priority: ha.priority, peer_address: ha.peer_address,
        peer_reachable: true, peer_hostname: `${running.system.hostname}-${ha.role === 'primary' ? 'standby' : 'primary'}`,
        peer_role: ha.role === 'primary' ? 'standby' : 'primary', peer_state: state === 'master' ? 'backup' : 'master',
        in_sync: true, local_hash: 'a1b2c3d4e5f60718', peer_hash: 'a1b2c3d4e5f60718',
        last_sync: new Date().toISOString(), last_heartbeat: new Date().toISOString(),
        virtual_ips: ha.virtual_ips,
      })
    }
    case 'GET /v1/system/update': return json(200, { current: '2.0.0', available: running.update.offline || mockInstalled ? '' : '2.0.1', installed: mockInstalled || undefined, output: '', supported: true, offline: running.update.offline, source: running.update.url, staged: staged ?? undefined })
    case 'POST /v1/system/update': mockInstalled = '1.4.2'; addEvent('success', 'GateNova 1.4.2 installed; reboot to switch to it'); return json(200, { output: 'Installed 1.4.2.' })
    case 'POST /v1/system/update/upload': {
      const m = /^gatenova-(\d[\w.+~-]*)\.update$/.exec(body?.name ?? '')
      if (!m) return json(422, { error: 'this is not a GateNova update file (gatenova-<version>.update)' })
      staged = { version: m[1], size: body.size, uploaded: new Date().toISOString(), signed: true }
      addEvent('info', `Update file for GateNova ${m[1]} uploaded and checked`)
      return json(200, staged)
    }
    case 'POST /v1/system/update/staged': {
      if (!staged) return json(400, { error: 'no update file has been uploaded' })
      mockInstalled = staged.version
      addEvent('success', `GateNova ${staged.version} installed; reboot to switch to it`); staged = null
      return json(200, { output: '' })
    }
    case 'DELETE /v1/system/update/staged': staged = null; return json(200, { ok: true })
    case 'POST /v1/system/reset-failed': addEvent('info', 'Failed service alerts cleared'); return json(200, { ok: true })
    case 'POST /v1/system/reboot': mockInstalled = ''; addEvent('warn', 'Reboot requested'); return json(200, { ok: true })
  }
  const hm = p.match(/^\/v1\/history\/(\d+)(\/restore)?$/)
  if (hm) {
    const snap = snapshots.get(Number(hm[1]))
    if (!snap) return json(404, { error: 'not found' })
    if (hm[2] && method === 'POST') { draftID = newID(); candidate = clone(snap); return json(200, state()) }
    return json(200, snap)
  }
  return json(404, { error: 'not found' })
}
