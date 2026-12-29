// Mirrors internal/config and internal/agent JSON.

export type WANType = 'dhcp' | 'pppoe' | 'static'

export interface WAN {
  id: string
  name: string
  device: string
  type: WANType
  enabled: boolean
  mtu?: number
  mac?: string
  /** 802.1Q tag of a DHCP or static line; PPPoE keeps its own in pppoe.vlan. */
  vlan?: number
  pppoe?: { username: string; password: string; service?: string; vlan?: number }
  static?: { address: string; gateway: string; dns: string[] }
  ipv6: { enabled: boolean; prefix_hint: number }
  priority: number
  weight: number
  monitor: string[]
  qos: { enabled: boolean; download_mbps: number; upload_mbps: number }
  /** New connections from private sources are let in (dropped by default). */
  allow_private?: boolean
}

export interface StaticLease { mac: string; ip: string; name: string }
export type DHCPOptionType = 'ip' | 'text' | 'hex' | 'domains'
export interface DHCPOption { code: number; type: DHCPOptionType; value: string }

export type Role = 'trusted' | 'iot' | 'guest' | 'custom'
export interface LAN {
  id: string
  name: string
  role: Role
  devices: string[]
  vlan?: number
  parent?: string
  address: string
  // dns: servers handed to devices; empty means the router itself.
  dhcp: {
    enabled: boolean; start: string; end: string; lease_hours: number; static_leases: StaticLease[]; dns: string[]
    /** Absent: GateNova hands out addresses. 'relay': requests go to the servers in relay. */
    mode?: 'relay'; relay?: string[]; options?: DHCPOption[]
  }
  ipv6: { enabled: boolean; subnet_id: number }
}

export type Action = 'pass' | 'block' | 'reject'

export interface Rule {
  id: string
  interface: string
  enabled: boolean
  action: Action
  family: 'any' | 'ipv4' | 'ipv6'
  protocol: 'any' | 'tcp' | 'udp' | 'tcp/udp' | 'icmp'
  source: string
  destination: string
  dest_port: string
  log: boolean
  description: string
  /** Only at these times, in GateNova's time zone. End before start: into the next morning. */
  schedule?: Schedule
}
export interface Schedule { days?: string[]; start: string; end: string }

export interface Alias { name: string; type: 'hosts' | 'ports'; values: string[]; description: string }

export interface PortForward {
  id: string
  name: string
  enabled: boolean
  wan: string
  protocol: 'tcp' | 'udp' | 'tcp/udp'
  external_port: string
  internal_ip: string
  internal_port: string
  source: string
  reflection: boolean
}

export type EncryptedProvider = 'cloudflare' | 'quad9' | 'google' | 'dnsnova' | 'custom'
export interface DNSFilter {
  enabled: boolean
  malware: boolean
  ads: boolean
  custom_lists: string[]
  blocked_domains: string[]
  allowed_domains: string[]
}
export interface DNSFilterStatus {
  enabled: boolean
  rules: number
  blocked: number
  updated?: string
  error?: string
  top_blocked?: { domain: string; count: number }[]
}
export interface RecursiveDNS {
  enabled: boolean
  qname_minimisation: boolean
  ipv6: boolean
  fallback: boolean
}
export interface DoQConfig {
  enabled: boolean
  servers?: string[]
}
export interface DNSForward {
  domain: string
  servers: string[]
}
export interface DNSGroup {
  lan: string
  filter?: '' | 'on' | 'off'
  isolate_local?: boolean
  blocked_domains?: string[]
  allowed_domains?: string[]
}
export interface NODConfig {
  enabled: boolean
  ignore?: string[]
}
export interface RecursiveStatus {
  enabled: boolean
  dnssec: boolean
  fallback: boolean
  healthy: boolean
  queries: number
  secure: number
  insecure: number
  bogus: number
  fallbacks: number
  intercepted?: boolean
  p50_ms: number
  p95_ms: number
}
export interface DNSFilterWhy {
  enabled: boolean
  blocked: boolean
  blocked_by: string[]
  allowed_by: string[]
}
export interface DNSNODEntry {
  time: string
  domain: string
  name: string
  client: string
  type: string
}
export interface DNSNODStatus {
  on: boolean
  state: { learning: boolean; learn_until?: string; total: number; since?: string }
  domains: DNSNODEntry[]
}
export interface DNSQueryLogEntry {
  time: string
  client: string
  proto: string
  name: string
  type: string
  rcode: string
  source: string
  ms: number
  filtered: boolean
  group?: string
  new_domain?: boolean
}
export interface DNSQueryLogResponse {
  state: { on: boolean; until?: string; full_ip: boolean; stopped?: string; count: number }
  entries: DNSQueryLogEntry[]
}
export interface DNSConfig {
  upstream: 'auto' | 'custom' | 'encrypted'
  servers: string[]
  encrypted: { provider: EncryptedProvider; protocol: 'dot' | 'doh'; servers: string[]; fallback: boolean }
  filter?: DNSFilter
  dnssec: boolean
  hosts: { name: string; ip: string }[]
  recursive?: RecursiveDNS
  doq?: DoQConfig
  forward?: DNSForward[]
  groups?: DNSGroup[]
  nod?: NODConfig
}
/** One encrypted DNS server as the forwarder reports it. */
export interface EncryptedServer {
  proto: 'dot' | 'doh' | 'doq'; host: string; addr?: string; port: number; path?: string
  state: 'unknown' | 'ok' | 'failing'; latency_ms: number; answers: number; errors: number
  last_ok?: string; last_error?: string; last_error_at?: string
}
export interface EncryptedStatus {
  state: 'starting' | 'ok' | 'fallback' | 'down'; message?: string; fallback: boolean
  servers: EncryptedServer[]; encrypted: number; clear: number; failed: number; last_clear?: string
}

export interface DeviceMeta {
  mac: string
  name?: string
  category?: string
  notes?: string
}

export interface DNSBlockedDomain {
  name: string
  count: number
}

export interface DeviceDNSActivity {
  available: boolean
  reason?: string
  filtering_enabled: boolean
  client_ip?: string
  group?: string
  since?: string
  last_seen?: string
  queries: number
  blocked: number
  blocked_cname: number
  blocked_group: number
  top_blocked: DNSBlockedDomain[]
  partial_coverage: boolean
  notes: string[]
}

export interface Config {
  schema: number
  system: { hostname: string; domain: string; timezone: string; flow_offload: boolean }
  wans: WAN[]
  multiwan: { mode: 'failover' | 'balance'; interval_sec: number; fail_count: number }
  lans: LAN[]
  dns: DNSConfig
  firewall: { aliases: Alias[]; rules: Rule[]; log_default_drop?: boolean; quarantined?: string[]; threat_feeds?: ThreatFeeds; countries?: Countries }
  port_forwards: PortForward[]
  management: { https_port: number; allow_lans: string[]; confirm_seconds: number; ssh?: SSHSettings }
  wireguard: WireGuard
  routes: StaticRoute[]
  policy_routes: PolicyRoute[]
  ddns: DDNS[]
  upnp: { enabled: boolean; wan: string; lans: string[] }
  iptv?: IPTV
  notify: Notify
  syslog: { enabled: boolean; server: string; port: number; protocol: 'udp' | 'tcp' }
  /** offline: never contact an update server; url: a mirror, '' for GateNova's releases. */
  update: { offline: boolean; url: string }
  ha?: HAConfig
  devices?: DeviceMeta[]
}

/** The provider's TV VLAN on a line's port, bridged to the set-top box's port. */
export interface IPTV { enabled: boolean; wan?: string; vlan?: number; port?: string }

export interface HAVirtualIP { interface: string; address: string }
export interface HAConfig {
  enabled: boolean
  role: 'primary' | 'standby'
  virtual_router_id: number
  priority: number
  preempt: boolean
  sync_interface: string
  peer_address: string
  sync_port: number
  shared_secret: string
  virtual_ips: HAVirtualIP[]
}
export interface HAStatus {
  enabled: boolean
  role: 'primary' | 'standby' | string
  vrrp_state: 'master' | 'backup' | 'fault' | 'maintenance' | 'disabled' | string
  maintenance?: boolean
  virtual_router_id: number
  priority: number
  peer_address: string
  peer_reachable: boolean
  peer_hostname?: string
  peer_role?: string
  peer_state?: string
  peer_version?: string
  in_sync: boolean
  sync_paused?: boolean
  local_hash?: string
  peer_hash?: string
  last_sync?: string
  last_heartbeat?: string
  last_error?: string
  virtual_ips: HAVirtualIP[]
}

export interface Webhook { id: string; name: string; enabled: boolean; format: 'json' | 'discord' | 'slack' | 'ntfy'; url: string }
export interface Notify {
  email: { enabled: boolean; server: string; port: number; security: 'starttls' | 'tls' | 'none'; username: string; password: string; from: string; to: string[] }
  webhooks: Webhook[]
  events: { wan_down: boolean; login_failures: boolean; new_device: boolean; config_change: boolean }
  min_outage_minutes: number
}
export interface TestResult { channel: string; ok: boolean; error: string }

export interface StaticRoute { id: string; enabled: boolean; destination: string; gateway: string; description: string }
export interface PolicyRoute {
  id: string
  name: string
  enabled: boolean
  source: string
  destination: string
  protocol: 'any' | 'tcp' | 'udp' | 'tcp/udp' | 'icmp'
  dest_port: string
  wan: string
  fallback: 'default' | 'drop'
}
export type DDNSProvider = 'cloudflare' | 'duckdns' | 'dynv6' | 'noip' | 'custom'
export interface DDNS { id: string; enabled: boolean; provider: DDNSProvider; hostname: string; wan: string; username: string; token: string; url: string }
export interface DDNSStatus { id: string; ip: string; updated: number; checked: number; error: string }
export interface UPnPMapping { protocol: string; external_port: number; target: string; description: string; expires: number }

export interface WGPeer {
  id: string
  name: string
  enabled: boolean
  kind: 'device' | 'site'
  public_key: string
  preshared_key: string
  address: string
  networks: string[]
  endpoint: string
  keepalive: number
  full_tunnel: boolean
}
export interface WireGuard {
  enabled: boolean
  listen_port: number
  private_key: string
  public_key: string
  address: string
  role: 'trusted' | 'custom'
  endpoint: string
  peers: WGPeer[]
}
export interface WGStatus {
  enabled: boolean
  public_key: string
  listen_port: number
  peers: { public_key: string; endpoint: string; handshake: number; rx: number; tx: number }[]
}
export interface WGKeys { private_key: string; public_key: string; preshared_key: string }

export interface Change { section: string; text: string }
/** seconds: the whole confirmation window, for the countdown. */
export interface ConfirmState { id: string; deadline: string; seconds: number; changes: Change[] }
export interface Degraded { since: string; reason: string }
export type HealthLevel = 'healthy' | 'warning' | 'critical'
export interface HealthCheck { id: string; level: HealthLevel; title: string; detail?: string; page?: string }
export interface HealthSummary { level: HealthLevel; checks: HealthCheck[] }

export interface RouterState {
  draft_id: string
  running: Config
  candidate: Config
  changes: Change[]
  needs_confirm: boolean
  /** How long applying the candidate would wait for confirmation. */
  confirm_seconds: number
  confirm?: ConfirmState
  /** The router could not get back to its saved settings; see Reapply. */
  degraded?: Degraded
  recovery_warning?: string
  version: string
}

export interface FieldError { path: string; message: string }

export interface WANStatus {
  id: string; name: string; type: WANType; ifname: string; enabled: boolean
  state: 'up' | 'down' | 'connecting' | 'disabled'; active: boolean
  ipv4: string; ipv6: string[]; latency_ms: number; loss_pct: number; since?: string
  /** Last probes, oldest first: latency in ms, -1 when lost. */
  history: number[]; jitter_ms: number
  rx_bps: number; tx_bps: number; priority: number; weight: number
  /** Taken down by hand (state is "down"); Connect, or a restart, brings it back. */
  disconnected?: boolean
}

/** One period of a WAN's probes. Latency and jitter average the answered
 *  ones; loss counts probes sent while the line was up. */
export interface QualityPoint {
  t: number; latency_ms: number; max_ms: number; jitter_ms: number
  loss_pct: number; down_sec: number; probes: number
}
export interface QualityHistory { step: number; points: QualityPoint[]; summary: QualityPoint }

export interface Status {
  system: {
    hostname: string; version: string; uptime_sec: number; cpu_pct: number; cpus: number
    mem_total: number; mem_used: number; load1: number; temp_c: number
    conntrack: number; conntrack_max: number; kernel: string; dry_run: boolean
  }
  wans: WANStatus[]
  lans: { id: string; name: string; ifname: string; address: string; dhcp: boolean; dhcp_relay?: boolean; ipv6: string[]; rx_bps: number; tx_bps: number }[]
  firewall: { rules: number; port_forwards: number; blocked: number; blocked_today: number; blocked_hours?: number[]; threat_ranges?: number; offload: boolean }
  qos: { enabled: boolean; lines: string[] }
  ipv6: { enabled: boolean; wan: string; prefix: string[] }
  dns: { upstream: string; servers: string[]; isp?: string[]; dnssec: boolean; encrypted?: EncryptedStatus; filter?: DNSFilterStatus; recursive?: RecursiveStatus; doq?: boolean; nod?: boolean }
  devices: { online: number; total: number }
  confirm?: ConfirmState
  pending_changes: number
  multiwan_mode: string
  health: HealthSummary
  update_available?: string
  update_installed?: string
}

export interface StagedUpdate { version: string; size: number; uploaded: string; signed: boolean }
export interface UpdateInfo { current: string; available: string; installed?: string; output: string; supported: boolean; offline: boolean; source: string; staged?: StagedUpdate }

export interface TrafficPoint { t: number; rx: number; tx: number }
export interface Usage { rx: number; tx: number }
/** active: heard from in the last minutes; idle: connected but quiet; offline: not seen for 30 minutes. */
export type DeviceState = 'active' | 'idle' | 'offline'
export interface Device { mac: string; ip: string; ipv6: string[]; hostname: string; custom_name?: string; category?: string; notes?: string; vendor?: string; lan: string; state: DeviceState; online: boolean; static: boolean; lease_end?: number; paused?: boolean; paused_until?: number; first_seen?: number; rx_bps: number; tx_bps: number; today: Usage; week: Usage; month: Usage }
/** One bar of a device's history: an hour, or a day (date, in GateNova's time zone). */
export interface UsagePoint { t: number; date?: string; rx: number; tx: number }
/** The last 24 hours and the last 30 days, oldest first. */
export interface UsageHistory { hours: UsagePoint[]; days: UsagePoint[] }
export interface EventItem { id: number; time: string; level: 'info' | 'success' | 'warn' | 'error'; text: string }
export interface HistoryEntry { id: number; time: string; summary: Change[]; note?: string; user?: string }
export interface NIC { name: string; mac: string; driver: string; carrier: boolean; speed_mbps: number }
export interface ApplyResult { changes: Change[]; reloaded: string[]; confirm?: ConfirmState; duration: string }

export interface RuleCounter { packets: number; bytes: number }
export interface FirewallStats {
  rules: Record<string, RuleCounter>
  forwards: Record<string, RuleCounter>
  system?: Record<string, RuleCounter>
  wan_guard: RuleCounter
  default_drop: RuleCounter
  /** Whether each scheduled rule applies now. */
  schedules?: Record<string, boolean>
}

export interface RuleMatchResult {
  verdict: 'pass' | 'block' | 'reject'
  matched_by: string
  rule_id?: string
  detail: string
  evaluated: number
}
export interface ThreatFeeds {
  enabled: boolean
  malware: boolean
  scanners: boolean
  custom_lists: string[]
  allowed_ips: string[]
}
export interface Countries {
  enabled: boolean
  mode: 'block' | 'allow'
  codes: string[]
  outbound: boolean
  update: boolean
  mirror?: string
}
export interface CountryStatus {
  enabled: boolean
  available: string[]
  version?: string
  date?: string
  online: boolean
  ipv4: number
  ipv6: number
  missing?: string[]
  blocked: number
  checked?: string
  error?: string
  // What the settings let in from the internet: port_forwards, wireguard,
  // upnp, wan_rules. Empty: what is blocked coming in is dropped anyway.
  inbound?: string[]
}
export interface ThreatFeedStatus {
  enabled: boolean
  ipv4: number
  ipv6: number
  blocked: number
  updated?: string
  error?: string
}
export interface Exposure {
  forwards: { name: string; wan: string; protocol: string; port: string; target: string; source: string }[]
  wan_rules: { id: string; wan: string; description: string; protocol: string; destination: string; port: string }[]
  listening: { proto: string; port: number; addr: string; service: string; from_wan: boolean }[]
  summary: string
}

export interface ConnState { proto: string; state: string; src: string; dst: string; sport: string; dport: string; nat?: string; ttl: number }
export interface CapturePacket { time: string; proto: string; src: string; dst: string; length: number; info?: string }
export interface CaptureResult { interface: string; count: number; truncated?: boolean; filename: string; pcap: string; packets: CapturePacket[] }
export interface Neighbor { ip: string; mac: string; dev: string; state: string }
export interface LogEntry { time: string; rule: string; action?: 'pass' | 'block' | 'reject' | ''; in: string; out: string; src: string; dst: string; proto: string; sport: string; dport: string; src_cc?: string; dst_cc?: string }

export interface Me { name: string; role: 'admin' | 'viewer'; totp: boolean; created: string; last_login?: string; ip?: string; since?: string }

export interface SSHSettings { enabled: boolean; port: number; keys_only: boolean }
export interface SSHKey { type: string; fingerprint: string; comment: string }
export interface APIToken {
  id: string
  name: string
  role: 'admin' | 'viewer'
  prefix: string
  owner: string
  created: string
  last_used?: string
}
export interface CertInfo {
  custom: boolean
  subject: string
  issuer: string
  sans: string[]
  not_before: string
  not_after: string
  fingerprint: string
  expired: boolean
  expiring_soon: boolean
}
export interface ACMEConfig {
  enabled: boolean
  domain: string
  email: string
  ca: 'letsencrypt' | 'staging' | 'custom'
  directory_url?: string
  provider: 'cloudflare' | 'webhook'
  has_token?: boolean
  token?: string
  webhook_url?: string
  last_run?: string
  last_ok?: string
  last_error?: string
}
export interface AuditEntry {
  time: string
  user: string
  role?: string
  ip: string
  via: string
  action: string
  outcome: 'ok' | 'denied' | 'error'
  detail?: string
}
export interface BackupPreview {
  encrypted: boolean
  need_passphrase?: boolean
  valid?: boolean
  hostname?: string
  wans?: number
  lans?: number
  changes?: Change[]
  needs_confirm?: boolean
}
