import type { Config } from './types'

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
const keyed = new Set(['wans', 'lans', 'routes', 'policy_routes', 'port_forwards', 'ddns', 'devices',
  'dns.forward', 'dns.groups', 'firewall.rules', 'firewall.aliases', 'wireguard.peers'])
const optionalKeyed = new Set(['devices', 'dns.forward', 'dns.groups'])

// The updater can close over a row index. Replay its edits by identity when
// a concurrent insert, delete or reorder has changed what that index means.
export function rebase(base: Config, local: Config, latest: Config, update?: (c: Config) => void) {
  if (same(base, latest)) return { candidate: local, conflict: false }
  const keys = [...new Set([...Object.keys(base), ...Object.keys(latest)])] as (keyof Config)[]
  const external = keys.filter(k => !same(base[k], latest[k]))
  if (update && external.every(k => same(base[k], local[k]))) {
    // Disjoint sections. Run the updater against the current draft, but
    // guard against callbacks that also copy stale, previously unchanged fields.
    const next: Config = JSON.parse(JSON.stringify(latest))
    update(next)
    if (external.every(k => same(next[k], latest[k]))) return { candidate: next, conflict: false }
  }
  let conflict = false
  const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v)
  function merge(path: string, before: any, mine: any, other: any): any {
    if (same(before, mine)) return other
    if (same(before, other) || same(mine, other)) return mine
    if ((path === '' || path === 'dns' || path === 'firewall' || path === 'wireguard') && isObj(before) && isObj(mine) && isObj(other)) {
      const result = { ...other }
      const keys = new Set([...Object.keys(before), ...Object.keys(mine)])
      for (const key of keys) {
        const next = merge(path ? path + '.' + key : key, before[key], mine[key], other[key])
        if (next === undefined) delete result[key]
        else result[key] = next
      }
      return result
    }
    const isOpt = optionalKeyed.has(path)
    const isList = (v: any) => Array.isArray(v) || (isOpt && v === undefined)
    if (keyed.has(path) && isList(before) && isList(mine) && isList(other)) {
      const bArr = before ?? [], mArr = mine ?? [], oArr = other ?? []
      const id = (row: any): string =>
        path === 'firewall.aliases' ? row.name.toLowerCase()
        : path === 'devices' ? row.mac.toLowerCase()
        : path === 'dns.forward' ? row.domain.toLowerCase()
        : path === 'dns.groups' ? row.lan
        : row.id
      const index = (rows: any[]) => new Map(rows.map(row => [id(row), row]))
      const a = index(bArr), b = index(mArr), c = index(oArr)
      if (a.size === bArr.length && b.size === mArr.length && c.size === oArr.length) {
        const rows = new Map(c)
        for (const k of new Set([...a.keys(), ...b.keys()])) {
          const next = merge(path + '[]', a.get(k), b.get(k), c.get(k))
          if (next === undefined) rows.delete(k)
          else rows.set(k, next)
        }
        const common = (m: Map<string, any>) => [...m.keys()].filter(k => a.has(k) && b.has(k) && c.has(k))
        const moved = !same(common(a), common(b))
        if (moved && !same(common(a), common(c)) && !same(common(b), common(c))) conflict = true
        // Keep the other side's order unless this edit explicitly reordered
        // existing rows. Insert new rows next to their original neighbours.
        const order = [...(moved ? b : c).keys()].filter(k => rows.has(k))
        const extra = [...(moved ? c : b).keys()].filter(k => rows.has(k))
        for (let i = 0; i < extra.length; i++) {
          const k = extra[i]
          if (order.includes(k)) continue
          const at = i ? order.indexOf(extra[i - 1]) + 1 : 0
          order.splice(at, 0, k)
        }
        const out = order.map(k => rows.get(k))
        return isOpt && out.length === 0 ? undefined : out
      }
    }
    conflict = true
    return mine
  }
  const candidate: Config = merge('', base, local, latest)
  return { candidate, conflict }
}
