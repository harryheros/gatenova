import type { Device } from './types'

const rules: [RegExp, string][] = [
  [/iphone|pixel|galaxy|android|phone|oneplus|xiaomi|redmi|ipad|tab/, 'phone'],
  [/macbook|laptop|thinkpad|xps|surface|chromebook|notebook/, 'laptop'],
  [/tv|roku|chromecast|firetv|fire-tv|appletv|apple-tv|shield/, 'tv'],
  [/xbox|playstation|ps4|ps5|switch|nintendo|steam/, 'gamepad'],
  [/printer|epson|brother|hp-|canon/, 'printer'],
  [/cam|doorbell|ring|nest-cam|arlo|wyze/, 'camera'],
  [/echo|homepod|sonos|speaker|nest-mini|google-home/, 'speaker'],
  [/nas|synology|qnap|server|truenas|unraid|proxmox|pi$|raspberry/, 'server'],
  [/pc|desktop|imac|mac-mini|macmini|workstation/, 'desktop'],
  [/thermostat|plug|bulb|hue|iot|esp|tasmota|shelly/, 'chip'],
]

/** Icon name for a device, guessed from its hostname. */
export function kind(d: Device): string {
  const n = (d.hostname || '').toLowerCase()
  return rules.find(([r]) => r.test(n))?.[1] ?? 'devices'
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
