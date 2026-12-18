// Time zones for the picker: the browser's list of IANA zones, grouped by
// region, each labelled with its city and current UTC offset. The router
// checks names against Go's embedded zone database, which has them all.

export type Zone = { id: string; label: string }
export type ZoneGroup = { region: string; zones: Zone[] }

/** The zone this browser is in, if it can tell. */
export const browserZone: string = (() => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || '' } catch { return '' }
})()

function allZones(): string[] {
  try {
    const list = (Intl as any).supportedValuesOf?.('timeZone') as string[] | undefined
    if (list?.length) return list
  } catch { /* older browser */ }
  return []
}

/** "UTC−08:00" for the zone's offset right now ("UTC" when zero). */
export function offset(id: string, at = new Date()): string {
  try {
    const name = new Intl.DateTimeFormat('en-US', { timeZone: id, timeZoneName: 'longOffset' })
      .formatToParts(at).find(p => p.type === 'timeZoneName')?.value ?? ''
    // "GMT-08:00" or "GMT" for zero.
    return name.replace('GMT', 'UTC').replace('-', '−')
  } catch { return '' }
}

/** The local time in a zone, e.g. "08:40". */
export function timeIn(id: string, at = new Date()): string {
  try { return at.toLocaleTimeString([], { timeZone: id, hour: '2-digit', minute: '2-digit' }) } catch { return '' }
}

/** "Argentina / Buenos Aires" for "America/Argentina/Buenos_Aires". */
export function city(id: string): string {
  const parts = id.split('/')
  return (parts.length > 1 ? parts.slice(1) : parts).join(' / ').replaceAll('_', ' ')
}

let baseCache: ZoneGroup[] | null = null

function buildGroups(extra: string): ZoneGroup[] {
  const ids = new Set(allZones())
  ids.delete('UTC')
  if (extra && extra !== 'UTC') ids.add(extra)
  const now = new Date()
  const groups = new Map<string, Zone[]>()
  for (const id of ids) {
    const region = id.includes('/') ? id.split('/')[0] : 'Other'
    const off = offset(id, now)
    const z = { id, label: off ? `${city(id)} (${off})` : city(id) }
    groups.get(region)?.push(z) ?? groups.set(region, [z])
  }
  const out = [{ region: '', zones: [{ id: 'UTC', label: 'UTC' }] }]
  for (const region of [...groups.keys()].sort()) {
    out.push({ region, zones: groups.get(region)!.sort((a, b) => a.label.localeCompare(b.label)) })
  }
  return out
}

/**
 * The zones grouped by region (Africa, America, …), UTC first. `keep` is
 * added if the browser does not list it, so a saved value always shows.
 */
export function zoneGroups(keep = ''): ZoneGroup[] {
  if (!baseCache) baseCache = buildGroups('')
  if (!keep || keep === 'UTC' || baseCache.some(g => g.zones.some(z => z.id === keep))) return baseCache
  return buildGroups(keep)
}
