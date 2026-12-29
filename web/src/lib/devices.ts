import type { Device } from './types'

const rules: [RegExp, string][] = [
  [/iphone|pixel|galaxy|android|phone|oneplus|xiaomi|redmi|ipad|tab|oppo|vivo|honor|motorola|realme|tecno|infinix/, 'phone'],
  [/macbook|laptop|thinkpad|xps|surface|chromebook|notebook/, 'laptop'],
  [/tv|roku|chromecast|firetv|fire-tv|appletv|apple-tv|shield/, 'tv'],
  [/xbox|playstation|ps4|ps5|switch|nintendo|steam|valve/, 'gamepad'],
  [/printer|epson|brother|hp-|canon/, 'printer'],
  [/cam|doorbell|ring|nest-cam|arlo|wyze|hikvision|dahua|reolink|eufy/, 'camera'],
  [/echo|homepod|sonos|speaker|nest-mini|google-home/, 'speaker'],
  [/nas|synology|qnap|server|truenas|unraid|proxmox|pi$|raspberry|vmware|qemu|hyper-v|supermicro|virtualbox/, 'server'],
  [/pc|desktop|imac|mac-mini|macmini|workstation/, 'desktop'],
  [/thermostat|plug|bulb|hue|iot|esp|espressif|tasmota|shelly|tuya/, 'chip'],
]

// Vendor names match whole words only: "Murata Manufacturing" is no
// doorbell ("ring"), and "Panasonic" no NAS.
const vendorRules: [RegExp, string][] = rules.map(([r, k]) => [new RegExp(`\\b(?:${r.source})\\b`), k])

export const deviceCategories: { value: string; label: string }[] = [
  { value: '', label: 'Automatic' },
  { value: 'phone', label: 'Phone' },
  { value: 'laptop', label: 'Laptop' },
  { value: 'desktop', label: 'Desktop' },
  { value: 'server', label: 'Server' },
  { value: 'tv', label: 'TV' },
  { value: 'gamepad', label: 'Game console' },
  { value: 'printer', label: 'Printer' },
  { value: 'camera', label: 'Camera' },
  { value: 'speaker', label: 'Speaker' },
  { value: 'chip', label: 'Smart device / IoT' },
]

/** Display label for a device: its custom label, else its hostname, else its
 *  card's maker, else its MAC address. Custom labels stay in the UI and are
 *  never published to DNS. */
export function deviceName(d: Device): string {
  return d.custom_name || d.hostname || (d.vendor && d.vendor !== 'Private MAC' ? d.vendor : '') || d.mac || 'Unknown device'
}

/** "Active", "Idle" or "Offline". */
export const stateName = (d: Device) => d.state[0].toUpperCase() + d.state.slice(1)

/** Icon name for a device: custom category if set, else guessed from hostname or hardware vendor. */
export function kind(d: Device): string {
  if (d.category) return d.category
  const h = (d.hostname || '').toLowerCase()
  const v = (d.vendor || '').toLowerCase()
  return (h && rules.find(([r]) => r.test(h))?.[1]) || (v && vendorRules.find(([r]) => r.test(v))?.[1]) || 'devices'
}

/** Group label for the dashboard map. */
export function group(d: Device): 'Computers' | 'Phones' | 'Other' {
  const k = kind(d)
  if (k === 'laptop' || k === 'desktop' || k === 'server') return 'Computers'
  if (k === 'phone') return 'Phones'
  return 'Other'
}

/** "1 Computer", "3 Computers": the group label for a count. */
export function groupLabel(g: ReturnType<typeof group>, n: number): string {
  if (g === 'Other') return 'Other'
  return n === 1 ? g.slice(0, -1) : g
}

export const ipNum = (ip: string) => ip.split('.').reduce((n, x) => n * 256 + (Number(x) || 0), 0)

/** Sorts devices by IPv4 address, 192.168.1.2 before 192.168.1.10; those
 *  without one come last. */
export function byAddress(a: Device, b: Device): number {
  const n = (d: Device) => d.ip && !d.ip.includes(':') ? ipNum(d.ip) : Number.MAX_SAFE_INTEGER
  return n(a) - n(b)
}
