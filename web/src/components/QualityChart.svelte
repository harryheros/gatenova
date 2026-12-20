<script lang="ts">
  import type { QualityPoint } from '../lib/types'
  import { ms, lossPct, duration } from '../lib/format'

  /** A WAN's latency over time, with packet loss and outages marked in a strip below. */
  let { points: raw, step: rawStep, height = 172 }: { points: QualityPoint[]; step: number; height?: number } = $props()
  let width = $state(300)
  let hover = $state<number | null>(null)

  const padL = 44, padR = 4, padT = 8, stripH = 6, stripGap = 10, padB = 22
  const w = $derived(Math.max(60, width - padL - padR))

  // Seconds since 1970 on this browser's clock, so periods line up with its hours and days.
  const local = (t: number) => t - new Date(t * 1000).getTimezoneOffset() * 60

  // At least 3 px per point: on a phone, neighbouring periods are merged
  // (15 minutes instead of 5, 2 hours instead of 1) on whole quarters or hours.
  const k = $derived(Math.max(1, Math.ceil(3 / (w / Math.max(1, raw.length)))))
  const step = $derived(rawStep * k)
  const points = $derived.by(() => {
    if (k === 1) return raw
    const out: QualityPoint[] = []
    let g: QualityPoint[] = [], key = NaN
    for (const p of raw) {
      const kk = Math.floor(local(p.t) / step)
      if (kk !== key && g.length) { out.push(merge(g)); g = [] }
      key = kk; g.push(p)
    }
    if (g.length) out.push(merge(g))
    return out
  })
  function merge(g: QualityPoint[]): QualityPoint {
    let sent = 0, lost = 0, ok = 0, lat = 0, jit = 0, max = 0, down = 0
    for (const p of g) {
      const l = Math.round((p.loss_pct * p.probes) / 100), a = p.probes - l
      sent += p.probes; lost += l; ok += a; lat += p.latency_ms * a; jit += p.jitter_ms * a
      max = Math.max(max, p.max_ms); down += p.down_sec
    }
    const r1 = (v: number) => Math.round(v * 10) / 10
    return { t: g[0].t, latency_ms: ok ? r1(lat / ok) : 0, max_ms: max, jitter_ms: ok ? r1(jit / ok) : 0,
      loss_pct: sent ? Math.round((lost * 10000) / sent) / 100 : 0, down_sec: down, probes: sent }
  }
  const h = $derived(height - padT - stripGap - stripH - padB)
  const stripY = $derived(padT + h + stripGap)
  const slot = $derived(points.length ? w / points.length : w)
  const cx = (i: number) => padL + slot * (i + 0.5)

  const answered = (p: QualityPoint) => p.probes > 0 && p.loss_pct < 100
  const known = (p: QualityPoint) => p.probes > 0 || p.down_sec > 0
  const empty = $derived(!points.some(known))

  // 1, 2, 3, 4, 5, 6 or 8 times a power of ten, so the middle line is round too.
  function niceMax(v: number) {
    if (v <= 4) return 4
    const exp = Math.pow(10, Math.floor(Math.log10(v)))
    for (const m of [1, 2, 3, 4, 5, 6, 8, 10]) if (m * exp >= v) return m * exp
    return 10 * exp
  }
  const max = $derived(niceMax(Math.max(0, ...points.filter(answered).map(p => p.latency_ms)) * 1.1))
  const y = (v: number) => padT + h - (Math.min(v, max) / max) * h

  // The line breaks where nothing was answered: no data, or the line was down.
  const runs = $derived.by(() => {
    const out: { line: string; area: string }[] = []
    let cur: [number, number][] = []
    const flush = () => {
      if (cur.length) {
        const line = cur.map(([x, v], k) => `${k ? 'L' : 'M'}${x.toFixed(1)},${v.toFixed(1)}`).join(' ')
        const solo = cur.length === 1 ? ` h${Math.min(2, slot).toFixed(1)}` : ''
        const base = (padT + h).toFixed(1)
        out.push({ line: line + solo, area: `${line}${solo} L${(cur[cur.length - 1][0] + (solo ? Math.min(2, slot) : 0)).toFixed(1)},${base} L${cur[0][0].toFixed(1)},${base} Z` })
      }
      cur = []
    }
    points.forEach((p, i) => (answered(p) ? cur.push([cx(i), y(p.latency_ms)]) : flush()))
    flush()
    return out
  })
  // Outages in red, loss in amber, one mark per run of periods; nothing
  // marked is a clean period.
  const marks = $derived.by(() => {
    const out: { i: number; n: number; cls: string }[] = []
    points.forEach((p, i) => {
      const cls = p.down_sec > 0 ? 'down' : p.loss_pct > 0 ? 'loss' : ''
      const last = out[out.length - 1]
      if (!cls) return
      if (last && last.cls === cls && last.i + last.n === i) last.n++
      else out.push({ i, n: 1, cls })
    })
    return out
  })
  const axis = (v: number) => (Number.isInteger(v) ? `${v} ms` : ms(v))

  // Time labels on whole hours (a day) or midnights (a week), as many as
  // fit, placed where that hour or day begins.
  const xLabels = $derived.by(() => {
    const day = rawStep < 3600, unit = day ? 3600 : 86400
    const at: { x: number; d: Date }[] = []
    points.forEach((p, i) => {
      const s = local(p.t), b = Math.ceil(s / unit) * unit
      if (b < s + step) at.push({ x: padL + slot * (i + (b - s) / step), d: new Date((p.t + b - s) * 1000) })
    })
    const room = Math.max(1, Math.floor(w / (day ? 62 : 46)))
    let every = 1
    for (const n of day ? [1, 2, 3, 4, 6, 12] : [1, 2, 3, 7]) {
      every = n
      if (at.filter(({ d }) => (day ? d.getHours() : d.getDate()) % n === 0).length <= room) break
    }
    return at.filter(({ d }) => (day ? d.getHours() : d.getDate()) % every === 0).map(({ x, d }) => {
      return {
        x, label: day ? d.toLocaleTimeString([], { hour: 'numeric' }) : d.toLocaleDateString([], { weekday: 'short' }),
        anchor: x < padL + 16 ? 'start' : x > padL + w - 16 ? 'end' : 'middle',
      }
    })
  })

  function span(i: number) {
    const p = points[i], last = i === points.length - 1
    const t = (s: number) => new Date(s * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
    const range = `${t(p.t)} – ${last ? 'now' : t(points[i + 1].t)}`
    return step < 3600 ? range : `${new Date(p.t * 1000).toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })}, ${range}`
  }
  const label = $derived.by(() => {
    const a = points.filter(answered)
    if (!a.length) return 'Line quality: no measurements yet'
    const lo = Math.min(...a.map(p => p.latency_ms)), hi = Math.max(...a.map(p => p.latency_ms))
    const lossy = points.filter(p => p.loss_pct > 0).length, down = points.filter(p => p.down_sec > 0).length
    return `Latency from ${ms(lo)} to ${ms(hi)}; ${lossy ? `packet loss in ${lossy} periods` : 'no packet loss'}; ${down ? `outages in ${down} periods` : 'no outages'}`
  })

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
      <text x={padL - 8} y={y(f * max) + 4} text-anchor="end" class="ax">{f === 0 ? '0' : axis(f * max)}</text>
    {/each}
    <rect x={padL} y={stripY} width={w} height={stripH} rx="2" class="track" />
    {#if empty}
      <text x={padL + w / 2} y={padT + h / 2} text-anchor="middle" class="ax">No measurements yet</text>
    {:else}
      {#each runs as r}
        <path d={r.area} class="area" />
        <path d={r.line} class="line" />
      {/each}
      {#each marks as m (m.i)}
        <rect x={padL + slot * m.i} y={stripY} width={Math.max(2, slot * m.n)} height={stripH} rx="1" class={m.cls} />
      {/each}
    {/if}
    {#if hover !== null}
      {@const p = points[hover]}
      <line x1={cx(hover)} x2={cx(hover)} y1={padT} y2={stripY + stripH} class="cross" />
      {#if answered(p)}<circle cx={cx(hover)} cy={y(p.latency_ms)} r="4" class="dot" />{/if}
    {/if}
    {#each xLabels as l}
      <text x={l.x} y={height - 6} text-anchor={l.anchor} class="ax">{l.label}</text>
    {/each}
  </svg>
  {#if hover !== null && points[hover]}
    {@const p = points[hover]}
    {@const tipX = cx(hover) > padL + w * 0.55 ? Math.max(4, cx(hover) - 186) : Math.max(4, Math.min(cx(hover) + 12, width - 180))}
    <div class="tip" style="left:{tipX}px">
      <div class="dim">{span(hover)}</div>
      {#if !known(p)}
        <div>No data</div>
      {:else}
        {#if answered(p)}
          <div><span class="sw"></span>Latency <b>{ms(p.latency_ms)}</b></div>
          {#if p.max_ms > p.latency_ms}<div class="sub">Peak <b>{ms(p.max_ms)}</b></div>{/if}
          <div class="sub">Jitter <b>{ms(p.jitter_ms)}</b></div>
        {/if}
        {#if p.probes > 0}<div class="sub">Packet loss <b>{lossPct(p.loss_pct)}</b></div>{/if}
        {#if p.down_sec > 0}<div class="sub">Down <b>{duration(p.down_sec)}</b></div>{/if}
      {/if}
    </div>
  {/if}
</div>

<style>
  .chart { position: relative; width: 100%; min-width: 0; overflow: hidden; }
  svg { display: block; touch-action: pan-y; }
  .ax { fill: var(--dim); font-size: 11px; }
  .grid { stroke: var(--chart-grid); }
  .line { fill: none; stroke: var(--chart-rx); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
  .area { fill: var(--chart-rx); opacity: .1; }
  .track { fill: var(--chart-grid); }
  .loss { fill: var(--amber); }
  .down { fill: var(--red); }
  .cross { stroke: var(--border-2); stroke-width: 1; }
  .dot { fill: var(--chart-rx); stroke: var(--card); stroke-width: 2; }
  .tip { position: absolute; top: 4px; background: var(--card); border: 1px solid var(--border-2); border-radius: 9px; padding: 7px 10px; font-size: 12.5px; pointer-events: none; min-width: 166px; box-shadow: var(--shadow-lg); z-index: 2; }
  .tip div { display: flex; align-items: center; gap: 6px; }
  .tip .sub { padding-left: 14px; }
  .tip b { margin-left: auto; font-weight: 600; }
  .sw { width: 8px; height: 2px; border-radius: 1px; display: inline-block; background: var(--chart-rx); }
</style>
