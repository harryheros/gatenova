<script lang="ts">
  import type { UsagePoint } from '../lib/types'
  import { bytes } from '../lib/format'
  import { labelIndexes } from '../lib/chart'

  /** Hourly or daily internet traffic as stacked bars: download, then upload on top. */
  let { points, mode, height = 150 }: { points: UsagePoint[]; mode: 'hours' | 'days'; height?: number } = $props()
  let width = $state(300)
  let hover = $state<number | null>(null)

  const padL = 52, padR = 4, padT = 8, padB = 22
  const w = $derived(Math.max(60, width - padL - padR))
  const h = $derived(height - padT - padB)
  const slot = $derived(points.length ? w / points.length : w)
  const barW = $derived(Math.max(2, Math.min(18, slot * 0.64)))

  // 1, 2, 3, 4, 5, 6 or 8 times a power of ten bytes: the middle line stays
  // a round number too (0 / 1.5 GB / 3 GB, never 1.25 GB).
  function niceMax(v: number) {
    if (v <= 0) return 1e6
    const exp = Math.pow(10, Math.floor(Math.log10(v)))
    for (const m of [1, 2, 3, 4, 5, 6, 8, 10]) if (m * exp >= v) return m * exp
    return 10 * exp
  }
  const total = (p: UsagePoint) => p.rx + p.tx
  const max = $derived(niceMax(Math.max(0, ...points.map(total))))
  const empty = $derived(points.every(p => total(p) === 0))
  const y = (v: number) => padT + h - (v / max) * h
  const cx = (i: number) => padL + slot * (i + 0.5)

  // A day bar carries GateNova's own date; an hour bar is shown in this browser's time.
  function dayOf(p: UsagePoint) {
    const [yy, mm, dd] = (p.date ?? '').split('-').map(Number)
    return yy ? new Date(yy, mm - 1, dd) : new Date(p.t * 1000)
  }
  const hourLabel = (p: UsagePoint) => new Date(p.t * 1000).toLocaleTimeString([], { hour: 'numeric' })
  const dayLabel = (p: UsagePoint) => dayOf(p).toLocaleDateString([], { month: 'short', day: 'numeric' })
  const xLabels = $derived(labelIndexes(points.length, w, mode === 'hours' ? 64 : 72).map((i, k, all) => ({
    x: cx(i), label: mode === 'hours' ? hourLabel(points[i]) : dayLabel(points[i]),
    anchor: k === 0 ? 'start' : k === all.length - 1 ? 'end' : 'middle',
  })))
  function tipTitle(i: number) {
    const p = points[i], last = i === points.length - 1
    if (mode === 'days') return last ? 'Today' : dayOf(p).toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })
    const to = new Date((p.t + 3600) * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
    return `${new Date(p.t * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })} – ${last ? 'now' : to}`
  }
  const sum = (k: 'rx' | 'tx') => points.reduce((a, p) => a + p[k], 0)
  const label = $derived(`Internet usage, ${mode === 'hours' ? 'last 24 hours' : 'last 30 days'}: download ${bytes(sum('rx'))}, upload ${bytes(sum('tx'))}`)

  function move(e: PointerEvent) {
    const r = (e.currentTarget as SVGElement).getBoundingClientRect()
    const px = e.clientX - r.left - padL
    hover = px < 0 || px > w || !points.length || empty ? null : Math.min(points.length - 1, Math.floor(px / slot))
  }
</script>

<div class="chart" bind:clientWidth={width}>
  <svg {width} {height} role="img" aria-label={label} onpointermove={move} onpointerdown={move} onpointerleave={() => (hover = null)}>
    {#each [0, 0.5, 1] as f}
      <line x1={padL} x2={padL + w} y1={y(f * max)} y2={y(f * max)} class="grid" />
      <text x={padL - 8} y={y(f * max) + 4} text-anchor="end" class="ax">{f === 0 ? '0' : bytes(f * max).replace('.0 ', ' ')}</text>
    {/each}
    {#if empty}
      <text x={padL + w / 2} y={padT + h / 2} text-anchor="middle" class="ax">No internet traffic in this period</text>
    {:else}
      {#each points as p, i (p.t)}
        {@const x0 = cx(i) - barW / 2}
        <g class:dim={hover !== null && hover !== i}>
          {#if p.rx > 0}<rect x={x0} y={y(p.rx)} width={barW} height={Math.max(0, padT + h - y(p.rx))} class="rx" />{/if}
          {#if p.tx > 0}<rect x={x0} y={y(total(p))} width={barW} height={Math.max(0, y(p.rx) - y(total(p)))} class="tx" />{/if}
        </g>
      {/each}
    {/if}
    {#each xLabels as l}
      <text x={l.x} y={height - 6} text-anchor={l.anchor} class="ax">{l.label}</text>
    {/each}
  </svg>
  {#if hover !== null && points[hover]}
    {@const p = points[hover]}
    {@const tipX = cx(hover) > padL + w * 0.55 ? Math.max(4, cx(hover) - 170) : Math.max(4, Math.min(cx(hover) + 10, width - 164))}
    <div class="tip" style="left:{tipX}px">
      <div class="dim">{tipTitle(hover)}</div>
      <div><span class="sw rx"></span>Down <b>{bytes(p.rx)}</b></div>
      <div><span class="sw tx"></span>Up <b>{bytes(p.tx)}</b></div>
    </div>
  {/if}
</div>

<style>
  .chart { position: relative; width: 100%; min-width: 0; overflow: hidden; }
  svg { display: block; touch-action: pan-y; }
  .ax { fill: var(--dim); font-size: 11px; }
  .grid { stroke: var(--chart-grid); }
  rect { transition: opacity .12s; }
  .rx { fill: var(--chart-rx); }
  .tx { fill: var(--chart-tx); }
  .dim rect { opacity: .35; }
  .sw.rx { background: var(--chart-rx); }
  .sw.tx { background: var(--chart-tx); }
  .tip { position: absolute; top: 4px; background: var(--card); border: 1px solid var(--border-2); border-radius: 9px; padding: 7px 10px; font-size: 12.5px; pointer-events: none; min-width: 150px; box-shadow: var(--shadow-lg); z-index: 2; }
  .tip div { display: flex; align-items: center; gap: 6px; }
  .tip b { margin-left: auto; font-weight: 600; }
  .sw { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }
</style>
