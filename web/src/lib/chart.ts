/**
 * Which points of a chart get a time label: up to six, spread evenly and at
 * least `gap` pixels apart, never two on the same point. With only a few
 * points (the chart has just started) there are fewer labels, instead of
 * several drawn on top of each other.
 */
export function labelIndexes(count: number, width: number, gap = 110): number[] {
  if (count < 2) return []
  const n = Math.min(6, count, Math.max(2, Math.floor(width / gap)))
  const out: number[] = []
  for (let k = 0; k < n; k++) {
    const i = Math.round((k / (n - 1)) * (count - 1))
    if (out[out.length - 1] !== i) out.push(i)
  }
  return out
}

/**
 * How many chips of the given widths fit in `avail` pixels, side by side
 * with `gap` between them. When not all fit, room is kept for a "+N" chip
 * of width `more`; when none fits, none is shown.
 */
export function chipsThatFit(widths: number[], avail: number, gap = 8, more = 48): number {
  let used = 0, n = 0
  for (const w of widths) {
    const next = used + (n ? gap : 0) + w
    if (next > avail) break
    used = next; n++
  }
  if (n === widths.length) return n
  while (n > 0) {
    let u = 0
    for (let i = 0; i < n; i++) u += (i ? gap : 0) + widths[i]
    if (u + gap + more <= avail) break
    n--
  }
  return n
}
