export function bps(v: number, digits = 1): string {
  if (!isFinite(v) || v <= 0) return '0 bps'
  const u = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps']
  let i = 0
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++ }
  return `${v.toFixed(i === 0 ? 0 : v < 100 ? digits : 0)} ${u[i]}`
}

/** Traffic and file sizes, in decimal units like the rates (1 GB = 1000 MB). */
export function bytes(v: number): string {
  if (!isFinite(v) || v <= 0) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++ }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`
}

/** Memory and disk sizes, in binary units as the kernel and hypervisors count them (1 GiB = 1024 MiB). */
export function ibytes(v: number): string {
  if (!isFinite(v) || v <= 0) return '0 B'
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let i = 0
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++ }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`
}

export function duration(sec: number): string {
  sec = Math.max(0, Math.floor(sec))
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60)
  if (d) return `${d}d ${h}h ${m}m`
  if (h) return `${h}h ${m}m`
  if (m) return `${m}m`
  return `${sec}s`
}

/** The two largest units of a duration, for a small tile: "2d 14h", "14h 22m"; days alone from 100 on. */
export function durationShort(sec: number): string {
  const parts = duration(sec).split(' ')
  return parts.slice(0, sec >= 100 * 86400 ? 1 : 2).join(' ')
}

/** Milliseconds: one decimal below 10 ms, whole numbers above. */
export function ms(v: number): string {
  return (v < 10 ? v.toFixed(1) : Math.round(v).toString()) + ' ms'
}

/** Packet loss: a little loss never shows as 0%. */
export function lossPct(v: number): string {
  if (v <= 0) return '0%'
  if (v < 0.1) return '<0.1%'
  if (v >= 99.5 && v < 100) return '>99%' // a line that answered at all is not 100% lost
  return (v < 10 ? Math.round(v * 10) / 10 : Math.round(v)) + '%'
}

export function since(iso?: string): string {
  if (!iso) return ''
  return duration((Date.now() - new Date(iso).getTime()) / 1000)
}

export function clock(iso: string): string {
  const d = new Date(iso)
  const today = new Date()
  const t = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  if (d.toDateString() === today.toDateString()) return t
  const y = new Date(today)
  y.setDate(y.getDate() - 1) // the calendar day before: a day is not always 24 hours
  if (d.toDateString() === y.toDateString()) return `Yesterday ${t}`
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + t
}

export function compact(n: number): string {
  if (n < 1000) return String(n)
  if (n < 1e6) return (n / 1000).toFixed(n < 1e4 ? 1 : 0) + 'K'
  return (n / 1e6).toFixed(1) + 'M'
}

export const typeLabel: Record<string, string> = { dhcp: 'DHCP', pppoe: 'PPPoE', static: 'Static' }
export const protoLabel: Record<string, string> = { any: 'Any', tcp: 'TCP', udp: 'UDP', 'tcp/udp': 'TCP/UDP', icmp: 'ICMP' }
