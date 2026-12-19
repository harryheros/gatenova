<script lang="ts">
  // Latency of a WAN's last probes (oldest left), as the agent's health
  // checks measured them. A lost probe is a red tick on the baseline.
  let { values, width = 132, height = 30, slots = 60 }: { values: number[]; width?: number; height?: number; slots?: number } = $props()
  const gid = $props.id()

  const pad = 3
  const geo = $derived.by(() => {
    const cap = Math.max(2, slots)
    const slice = values.length > cap ? values.slice(-cap) : values
    const ok = slice.filter(v => v >= 0)
    if (!ok.length) return null
    let lo = Math.min(...ok), hi = Math.max(...ok)
    const span = Math.max(hi - lo, 2) // a flat 2 ms band does not look like a storm
    lo -= span * 0.15; hi += span * 0.15
    const step = (width - pad * 2) / (cap - 1)
    const x0 = width - pad - (slice.length - 1) * step
    const y = (v: number) => height - pad - ((v - lo) / (hi - lo)) * (height - pad * 2)
    const lines: string[] = []
    const areas: string[] = []
    let cur = '', firstX = 0, lastX = 0, segLen = 0
    const lost: number[] = []
    const flush = () => {
      if (!cur) return
      lines.push(cur)
      if (segLen > 1) areas.push(`${cur} L${lastX.toFixed(1)},${height - 0.5} L${firstX.toFixed(1)},${height - 0.5} Z`)
      cur = ''; segLen = 0
    }
    slice.forEach((v, i) => {
      const x = x0 + i * step
      if (v < 0) { lost.push(x); flush(); return }
      if (!cur) firstX = x
      lastX = x; segLen++
      cur += `${cur ? 'L' : 'M'}${x.toFixed(1)},${y(v).toFixed(1)}`
    })
    flush()
    const last = slice.at(-1)!
    return { lines, areas, count: slice.length, lost, dot: last >= 0 ? { x: x0 + (slice.length - 1) * step, y: y(last) } : null, min: Math.min(...ok), max: Math.max(...ok) }
  })
  const label = $derived(geo
    ? `Latency over the last ${geo.count} ${geo.count === 1 ? 'check' : 'checks'}: ${geo.min.toFixed(1)} to ${geo.max.toFixed(1)} ms${geo.lost.length ? `, ${geo.lost.length} lost` : ''}`
    : 'No responses to recent health checks')
</script>

<svg class="spark" viewBox="0 0 {width} {height}" width={width} height={height} role="img" aria-label={label}>
  <title>{label}</title>
  <defs>
    <linearGradient id="{gid}-sp" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" class="sp-stop" stop-opacity=".22" />
      <stop offset="1" class="sp-stop" stop-opacity="0" />
    </linearGradient>
  </defs>
  <line class="base" x1={pad} x2={width - pad} y1={height - 0.5} y2={height - 0.5} />
  {#if geo}
    {#each geo.areas as a}<path d={a} fill="url(#{gid}-sp)" />{/each}
    {#each geo.lines as d}<path class="ln" {d} />{/each}
    {#each geo.lost as x}<line class="lost" x1={x} x2={x} y1={height - 7} y2={height} />{/each}
    {#if geo.dot}<circle class="now" cx={geo.dot.x} cy={geo.dot.y} r="2.4" />{/if}
  {/if}
</svg>

<style>
  .spark { display: block; overflow: visible; }
  .base { stroke: var(--border); stroke-width: 1; }
  .sp-stop { stop-color: var(--chart-rx); }
  .ln { fill: none; stroke: var(--chart-rx); stroke-width: 1.5; stroke-linejoin: round; stroke-linecap: round; }
  :global(:root[data-theme='dark']) .ln { filter: drop-shadow(0 0 3px rgba(34, 211, 238, 0.8)); }
  .lost { stroke: var(--red); stroke-width: 1.5; }
  .now { fill: var(--chart-rx); filter: drop-shadow(0 0 3px var(--chart-rx)); }
</style>
