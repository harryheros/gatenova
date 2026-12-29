import type { Config, EncryptedServer } from './types'

/** Encrypted DNS providers with fixed addresses (internal/config/dns.go). */
export const providers = [
  { id: 'cloudflare', name: 'Cloudflare', host: 'cloudflare-dns.com', addrs: ['1.1.1.1', '1.0.0.1'], note: '' },
  { id: 'quad9', name: 'Quad9', host: 'dns.quad9.net', addrs: ['9.9.9.9', '149.112.112.112'], note: 'Blocks domains known to spread malware' },
  { id: 'google', name: 'Google', host: 'dns.google', addrs: ['8.8.8.8', '8.8.4.4'], note: '' },
] as const

export const protoName = (p: string) => (p === 'doq' ? 'DNS over QUIC' : p === 'doh' ? 'DNS over HTTPS' : 'DNS over TLS')
export const protoShort = (p: string) => (p === 'doq' ? 'QUIC' : p === 'doh' ? 'HTTPS' : 'TLS')

/** Short name for what the running config uses, e.g. "Cloudflare · TLS". */
export function encryptedLabel(dns: Config['dns']): string {
  const e = dns.encrypted
  if (dns.doq?.enabled) {
    if (dns.doq.servers?.length) return 'Custom servers · QUIC'
    if (e.provider === 'dnsnova') return 'Your DNSNova · QUIC'
    return 'Custom servers · QUIC'
  }
  const proto = protoShort(e.protocol)
  const p = providers.find(x => x.id === e.provider)
  if (p) return `${p.name} · ${proto}`
  if (e.provider === 'dnsnova') return 'Your DNSNova'
  return 'Custom servers'
}

/** The servers the listed providers use, as the agent reports them. */
export function presetServers(dns: Config['dns']): EncryptedServer[] {
  const p = providers.find(x => x.id === dns.encrypted.provider)
  if (!p) return []
  const doh = dns.encrypted.protocol === 'doh'
  return p.addrs.map(a => ({ proto: doh ? 'doh' : 'dot', host: p.host, addr: a, port: doh ? 443 : 853, path: doh ? '/dns-query' : undefined, state: 'unknown', latency_ms: 0, answers: 0, errors: 0 }))
}

/** Whether a server address is a name the router must look up first. */
export function needsLookup(s: string): boolean {
  const host = s.trim().replace(/^(tls|https):\/\//, '').replace(/[/:].*$/, '').replace(/^\[.*$/, '')
  return host !== '' && !/^\d+\.\d+\.\d+\.\d+$/.test(host)
}
