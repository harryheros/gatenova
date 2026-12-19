<script lang="ts">
  import type { TrafficPoint } from '../lib/types'
  import { bps } from '../lib/format'
  import { labelIndexes } from '../lib/chart'

  let { points: raw, height = 230, compact = false }: { points: TrafficPoint[]; height?: number; compact?: boolean } = $props()
  const gid = $props.id()
  let width = $state(300)
  // Phones get a calmer line: average into at most ~60 points.
  const points = $derived.by(() => {
    if (!compact || raw.length <= 60) return raw
    const n = Math.ceil(raw.length / 60), out: TrafficPoint[] = []
    for (let i = 0; i < raw.length; i += n) {
      const b = raw.slice(i, i + n)
      out.push({ t: b[b.length - 1].t, rx: b.reduce((a, p) => a + p.rx, 0) / b.length, tx: b.reduce((a, p) => a + p.tx, 0) / b.length })
    }
    return out
  })
  let hover = $state<number | null>(null)

  const padL = $derived(compact ? 0 : 64), padR = $derived(compact ? 0 : 8), padT = $derived(compact ? 8 : 12), padB = $derived(compact ? 2 : 26)

  function niceMax(v: number) {
    if (v <= 0) return 1e6
    const exp = Math.pow(10, Math.floor(Math.log10(v)))
    for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * exp >= v) return m * exp
    return 10 * exp
  }

  const max = $derived(niceMax(Math.max(1, ...points.map(p => Math.max(p.rx, p.tx))) * 1.08))
  const w = $derived(Math.max(60, width - padL - padR))
  const h = $derived(height - padT - padB)
  const x = (i: number) => padL + (points.length <= 1 ? 0 : (i / (points.length - 1)) * w)
  const y = (v: number) => padT + h - (v / max) * h

  function smooth(vals: number[]): string {
    if (!vals.length) return ''
    const pts = vals.map((v, i) => [x(i), y(v)])
    let d = `M${pts[0][0]},${pts[0][1]}`
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[Math.max(0, i - 1)], p1 = pts[i], p2 = pts[i + 1], p3 = pts[Math.min(pts.length - 1, i + 2)]
      const t = 0.18
      const c1 = [p1[0] + (p2[0] - p0[0]) * t, Math.max(padT, Math.min(padT + h, p1[1] + (p2[1] - p0[1]) * t))]
      const c2 = [p2[0] - (p3[0] - p1[0]) * t, Math.max(padT, Math.min(padT + h, p2[1] - (p3[1] - p1[1]) * t))]
      d += ` C${c1[0].toFixed(1)},${c1[1].toFixed(1)} ${c2[0].toFixed(1)},${c2[1].toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`
    }
    return d
  }
  const rxLine = $derived(smooth(points.map(p => p.rx)))
  const txLine = $derived(smooth(points.map(p => p.tx)))
  const base = $derived(points.length ? ` L${x(points.length - 1)},${padT + h} L${padL},${padT + h} Z` : '')
  const ticks = $derived([0, 0.25, 0.5, 0.75, 1].map(f => f * max))
  const span = $derived(points.length > 1 ? points[points.length - 1].t - points[0].t : 0)
  const xLabels = $derived.by(() => {
    const idx = labelIndexes(points.length, w)
    return idx.map((i, k) => {
      const n = idx.length
      const d = new Date(points[i].t * 1000)
      // Seconds while the window is short enough for minute labels to
      // repeat; never minutes and seconds alone, which read like a time
      // of day ("24:02").
      const label = span > 600
        ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      return { x: x(i), label, anchor: k === 0 ? 'start' : k === n - 1 ? 'end' : 'middle' }
    })
  })

  function move(e: PointerEvent) {
    const r = (e.currentTarget as SVGElement).getBoundingClientRect()
    const px = e.clientX - r.left
    if (px < padL || points.length < 2) { hover = null; return }
    hover = Math.max(0, Math.min(points.length - 1, Math.round(((px - padL) / w) * (points.length - 1))))
  }
</script>

<div class="chart" bind:clientWidth={width}>
  <svg {width} {height} role="img" aria-label="Internet traffic" onpointermove={move} onpointerleave={() => (hover = null)}>
    <defs>
      <linearGradient id="{gid}-rx" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="s-rx" stop-opacity=".42" /><stop offset=".65" class="s-rx" stop-opacity=".12" /><stop offset="1" class="s-rx" stop-opacity="0" /></linearGradient>
      <linearGradient id="{gid}-tx" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="s-tx" stop-opacity=".34" /><stop offset=".65" class="s-tx" stop-opacity=".09" /><stop offset="1" class="s-tx" stop-opacity="0" /></linearGradient>
    </defs>
    {#if !compact}
      {#each ticks as t}
        <line x1={padL} x2={padL + w} y1={y(t)} y2={y(t)} class="grid" />
        <text x={padL - 10} y={y(t) + 4} text-anchor="end" class="ax">{bps(t, 0)}</text>
      {/each}
      {#each xLabels as l}
        <text x={l.x} y={height - 6} text-anchor={l.anchor} class="ax">{l.label}</text>
      {/each}
    {/if}
    {#if points.length > 1}
      <path d={rxLine + base} fill="url(#{gid}-rx)" />
      <path d={txLine + base} fill="url(#{gid}-tx)" />
      <path d={rxLine} fill="none" class="l-rx" stroke-width={compact ? 2.5 : 2} stroke-linecap="round" stroke-linejoin="round" />
      <path d={txLine} fill="none" class="l-tx" stroke-width={compact ? 2.5 : 2} stroke-linecap="round" stroke-linejoin="round" />
    {:else if !compact}
      <text x={padL + w / 2} y={padT + h / 2} text-anchor="middle" class="ax">Waiting for traffic samples…</text>
    {/if}
    {#if hover !== null && points[hover]}
      <line x1={x(hover)} x2={x(hover)} y1={padT} y2={padT + h} class="cursor" stroke-dasharray="3 3" />
      <circle cx={x(hover)} cy={y(points[hover].rx)} r="4" class="p-rx" stroke-width="2" />
      <circle cx={x(hover)} cy={y(points[hover].tx)} r="4" class="p-tx" stroke-width="2" />
    {/if}
  </svg>
  {#if hover !== null && points[hover]}
    {@const p = points[hover]}
    {@const tipX = x(hover) > padL + w * 0.62 ? Math.max(8, x(hover) - 172) : Math.max(8, Math.min(x(hover) + 12, width - 170))}
    <div class="tip" style="left:{tipX}px">
      <div class="dim">{new Date(p.t * 1000).toLocaleTimeString()}</div>
      <div><span class="sw rx"></span>Down <b>{bps(p.rx)}</b></div>
      <div><span class="sw tx"></span>Up <b>{bps(p.tx)}</b></div>
    </div>
  {/if}
</div>

<style>
  .chart { position: relative; width: 100%; min-width: 0; overflow: hidden; }
  svg { display: block; touch-action: pan-y; }
  .ax { fill: var(--dim); font-size: 11.5px; }
  .grid { stroke: var(--chart-grid); }
  .cursor { stroke: var(--border-3); }
  .s-rx { stop-color: var(--chart-rx); }
  .s-tx { stop-color: var(--chart-tx); }
  .l-rx { stroke: var(--chart-rx); }
  .l-tx { stroke: var(--chart-tx); }
  :global(:root[data-theme='dark']) .l-rx { filter: drop-shadow(0 0 5px rgba(34, 211, 238, 0.75)); }
  :global(:root[data-theme='dark']) .l-tx { filter: drop-shadow(0 0 5px rgba(167, 139, 250, 0.75)); }
  :global(:root[data-theme='dark']) .s-rx:first-child { stop-opacity: .58; }
  :global(:root[data-theme='dark']) .s-tx:first-child { stop-opacity: .5; }
  .p-rx { fill: var(--chart-rx); stroke: var(--card); }
  .p-tx { fill: var(--chart-tx); stroke: var(--card); }
  .sw.rx { background: var(--chart-rx); }
  .sw.tx { background: var(--chart-tx); }
  .tip { position: absolute; top: 10px; background: var(--card); border: 1px solid var(--border-2); border-radius: 9px; padding: 8px 11px; font-size: 12.5px; pointer-events: none; min-width: 150px; box-shadow: var(--shadow-lg); }
  .tip div { display: flex; align-items: center; gap: 6px; }
  .tip b { margin-left: auto; font-weight: 600; }
  .sw { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }
</style>
