import qrcode from 'qrcode-generator'
import type { Config, WGPeer } from './types'

const toInt = (ip: string) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0)
const toIP = (n: number) => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.')

// networkOf("192.168.1.1/24") -> "192.168.1.0/24"
export function networkOf(cidr: string): string {
  const [ip, bits] = cidr.split('/')
  const b = Number(bits)
  if (!ip || !(b >= 0 && b <= 32)) return cidr
  const size = 2 ** (32 - b)
  return `${toIP(Math.floor(toInt(ip) / size) * size)}/${b}`
}

// nextFree picks the lowest host in the tunnel subnet not used by the
// router or another peer.
export function nextFree(wgAddress: string, peers: WGPeer[]): string {
  const [ip, bits] = wgAddress.split('/')
  const size = 2 ** (32 - Number(bits))
  const base = Math.floor(toInt(ip) / size) * size
  const used = new Set([ip, ...peers.map(p => p.address.split('/')[0])])
  for (let n = base + 1; n < base + size - 1; n++) if (!used.has(toIP(n))) return toIP(n) + '/32'
  return ''
}

// What a device or the other site may reach through the tunnel when it
// does not send everything: every local network plus the tunnel itself.
export function localNetworks(c: Config): string[] {
  return [...c.lans.map(l => networkOf(l.address)), networkOf(c.wireguard.address)]
}

export function deviceConfig(c: Config, p: WGPeer, privateKey: string, endpoint: string): string {
  const wg = c.wireguard
  return [
    '[Interface]',
    `PrivateKey = ${privateKey}`,
    `Address = ${p.address}`,
    `DNS = ${wg.address.split('/')[0]}`,
    '',
    '[Peer]',
    `PublicKey = ${wg.public_key}`,
    ...(p.preshared_key ? [`PresharedKey = ${p.preshared_key}`] : []),
    `AllowedIPs = ${p.full_tunnel ? '0.0.0.0/0' : localNetworks(c).join(', ')}`,
    `Endpoint = ${endpoint}`,
    'PersistentKeepalive = 25',
    '',
  ].join('\n')
}

// qrPath draws a QR code as one SVG path in module units.
export function qrPath(text: string): { size: number; d: string } {
  const qr = qrcode(0, 'M')
  qr.addData(text)
  qr.make()
  const n = qr.getModuleCount()
  let d = ''
  for (let r = 0; r < n; r++) for (let col = 0; col < n; col++) if (qr.isDark(r, col)) d += `M${col} ${r}h1v1h-1z`
  return { size: n, d }
}
