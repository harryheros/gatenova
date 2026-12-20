import type { DHCPOption, DHCPOptionType } from './types'

/** Options most networks reach for, in the order they are offered. */
export const presetOptions: { code: number; name: string; type: DHCPOptionType; placeholder: string }[] = [
  { code: 42, name: 'NTP servers', type: 'ip', placeholder: '192.168.1.2' },
  { code: 119, name: 'Domain search', type: 'domains', placeholder: 'lan, corp.example.com' },
  { code: 66, name: 'TFTP server', type: 'text', placeholder: 'tftp.lan' },
  { code: 67, name: 'Boot file', type: 'text', placeholder: 'pxelinux.0' },
  { code: 150, name: 'TFTP server addresses', type: 'ip', placeholder: '192.168.1.5' },
  { code: 252, name: 'Proxy auto-config URL', type: 'text', placeholder: 'http://wpad.lan/wpad.dat' },
  { code: 43, name: 'Vendor-specific', type: 'hex', placeholder: '01:04:c0:a8:01:0a' },
]

// As GateNova checks them: options that take one kind of value only.
const ipCodes = [7, 9, 16, 21, 32, 33, 41, 42, 44, 45, 48, 49, 65, 68, 69, 70, 71, 74, 92, 120, 150]
const textCodes = [17, 18, 40, 64, 66, 67, 100, 101, 114, 252]

/** The kind of value an option code takes, or undefined when any. */
export function fixedType(code: number): DHCPOptionType | undefined {
  if (code === 43) return 'hex'
  if (code === 119) return 'domains'
  if (ipCodes.includes(code)) return 'ip'
  if (textCodes.includes(code)) return 'text'
}

export const typeNames: Record<DHCPOptionType, string> = { ip: 'IPv4 addresses', text: 'Text', hex: 'Hex bytes', domains: 'Domain names' }
export const typePlaceholder: Record<DHCPOptionType, string> = { ip: '192.168.1.2, 192.168.1.3', text: 'text', hex: '01:04:c0:a8:01:0a', domains: 'lan, corp.example.com' }

export const optionName = (o: DHCPOption) => presetOptions.find(p => p.code === o.code)?.name ?? `Option ${o.code}`
