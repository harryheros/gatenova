import type { LAN, Role, WAN } from './types'

/** The line's 802.1Q tag; PPPoE keeps its own (see config.WAN.VLAN). */
export function wanTag(w: WAN): number {
  return (w.type === 'pppoe' ? w.pppoe?.vlan : w.vlan) || 0
}

/** Sets the line's tag where the router reads it for its type. */
export function setWanTag(w: WAN, tag: number) {
  delete w.vlan
  if (w.type === 'pppoe') { if (w.pppoe) w.pppoe.vlan = tag }
  else if (tag) w.vlan = tag
}

/** The Ethernet device under the line: the port, or its VLAN device. */
export function wanLower(w: WAN): string {
  const t = wanTag(w)
  return t ? `${w.device}.${t}` : w.device
}

/** Same naming as config.WAN.IfName on the router. */
export function wanIfName(w: WAN): string {
  return w.type === 'pppoe' ? 'ppp-' + w.id : wanLower(w)
}

// Same naming as config.LAN.IfName on the router.
export function ifName(l: LAN): string {
  if (l.vlan) return 'vl-' + l.id
  return l.devices.length > 1 ? 'br-' + l.id : l.devices[0] ?? ''
}

export const roles: { id: Role; label: string; icon: string; blurb: string; badge: string }[] = [
  { id: 'trusted', label: 'Trusted', icon: 'home', badge: 'blue', blurb: 'Full access to the internet, GateNova, and local networks (except guest networks).' },
  { id: 'iot', label: 'IoT', icon: 'chip', badge: 'violet', blurb: 'Internet only. Trusted networks can initiate connections to IoT devices for casting or smart-home control.' },
  { id: 'guest', label: 'Guest', icon: 'user', badge: 'amber', blurb: 'Internet only, isolated from all local networks in both directions.' },
  { id: 'custom', label: 'Custom', icon: 'custom', badge: '', blurb: 'Allows only DHCP, DNS, and ping by default; add firewall rules for additional access.' },
]
export const roleOf = (r: Role) => roles.find(x => x.id === r) ?? roles[0]
