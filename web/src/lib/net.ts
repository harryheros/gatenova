import type { LAN, Role } from './types'

// Same naming as config.LAN.IfName on the router.
export function ifName(l: LAN): string {
  if (l.vlan) return 'vl-' + l.id
  return l.devices.length > 1 ? 'br-' + l.id : l.devices[0] ?? ''
}

export const roles: { id: Role; label: string; icon: string; blurb: string; badge: string }[] = [
  { id: 'trusted', label: 'Trusted', icon: 'lock', badge: 'blue', blurb: 'Full access to the internet, the router, and local networks (except guest networks).' },
  { id: 'iot', label: 'IoT', icon: 'chip', badge: 'violet', blurb: 'Internet only. Trusted networks can initiate connections to IoT devices for casting or smart-home control.' },
  { id: 'guest', label: 'Guest', icon: 'user', badge: 'amber', blurb: 'Internet only, isolated from all local networks in both directions.' },
  { id: 'custom', label: 'Custom', icon: 'list', badge: '', blurb: 'Allows only DHCP, DNS, and ping by default; add firewall rules for additional access.' },
]
export const roleOf = (r: Role) => roles.find(x => x.id === r) ?? roles[0]
