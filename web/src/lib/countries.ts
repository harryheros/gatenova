// Country names for country blocking, in English like the rest of the
// interface. The registries file some blocks under EU, Europe at large.
let names: Intl.DisplayNames | undefined
try {
  names = new Intl.DisplayNames(['en'], { type: 'region' })
} catch { /* without it, codes stand alone */ }

const special: Record<string, string> = { EU: 'Europe, no single country' }

export function countryName(code: string): string {
  if (special[code]) return special[code]
  try {
    return names?.of(code) ?? code
  } catch {
    return code
  }
}
