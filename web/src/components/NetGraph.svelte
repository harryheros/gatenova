<script lang="ts">
  // A live map of the network: the internet, each WAN, the router, each
  // network. Dots run along a link only while traffic does, more and
  // faster the more there is (log scale): download (blue) towards the
  // devices, upload (green) back. A line that is down is a still, dashed
  // red line. Nothing moves with reduced motion; busy links are drawn
  // stronger instead.
  import { onMount } from 'svelte'
  import { prefersReducedMotion } from 'svelte/motion'
  import { bps } from '../lib/format'
  import { theme } from '../lib/theme.svelte'
  import type { Status, Device } from '../lib/types'
  import Icon from './Icon.svelte'
  import SectionIcon from './SectionIcon.svelte'

  let { status, devices, wgPeers = 0 }: { status: Status; devices: Device[]; wgPeers?: number } = $props()

  const W = 640, ROW = 48
  type Pt = [number, number]
  type Edge = { id: string; a: Pt; b: Pt; state: 'up' | 'down' | 'connecting' | 'idle'; down: number; up: number; tip: string }

  const wans = $derived(status.wans.filter(w => w.enabled))
  const nets = $derived([
    ...status.lans.map(l => {
      const n = devices.filter(d => d.online && d.lan === l.id).length
      return { id: l.id, name: l.name, count: n, down: l.tx_bps, up: l.rx_bps, live: true,
        tip: `${l.name} · ↓ ${bps(l.tx_bps)} ↑ ${bps(l.rx_bps)} · ${n} online` }
    }),
    ...(wgPeers ? [{ id: 'wg', name: 'WireGuard', count: wgPeers, down: 0, up: 0, live: false, tip: `WireGuard · ${wgPeers} ${wgPeers === 1 ? 'peer' : 'peers'}` }] : []),
  ])
  const H = $derived(Math.max(2, wans.length, nets.length) * ROW + 28)
  const ys = (n: number, i: number) => H / 2 + (i - (n - 1) / 2) * ROW
  // Node centres and half-widths: the three gaps between columns are equal.
  const X = { net: 22, wan: 185, router: 372, lan: 576 }
  const HW = { net: 18, wan: 46, router: 42, lan: 63 }
  const online = $derived(wans.filter(w => w.state === 'up'))

  const edges = $derived.by((): Edge[] => {
    const out: Edge[] = []
    wans.forEach((w, i) => {
      const y = ys(wans.length, i)
      const st = w.state === 'up' ? 'up' : w.state === 'connecting' ? 'connecting' : 'down'
      const tip = w.state === 'up' ? `${w.name} · ↓ ${bps(w.rx_bps)} ↑ ${bps(w.tx_bps)} · ${w.latency_ms.toFixed(1)} ms` : `${w.name} · ${w.state}`
      out.push({ id: `i-${w.id}`, a: [X.net + HW.net, H / 2], b: [X.wan - HW.wan, y], state: st, down: w.rx_bps, up: w.tx_bps, tip })
      out.push({ id: `w-${w.id}`, a: [X.wan + HW.wan, y], b: [X.router - HW.router, H / 2], state: st, down: w.rx_bps, up: w.tx_bps, tip })
    })
    nets.forEach((n, j) => {
      out.push({ id: `l-${n.id}`, a: [X.router + HW.router, H / 2], b: [X.lan - HW.lan, ys(nets.length, j)], state: n.live ? 'up' : 'idle', down: n.down, up: n.up, tip: n.tip })
    })
    return out
  })

  // Cubic curve leaving and arriving horizontally.
  const ctrl = (e: Edge) => { const dx = (e.b[0] - e.a[0]) / 2; return [e.a, [e.a[0] + dx, e.a[1]], [e.b[0] - dx, e.b[1]], e.b] as Pt[] }
  const path = (e: Edge) => { const [p0, p1, p2, p3] = ctrl(e); return `M${p0}C${p1} ${p2} ${p3}` }
  function at(c: Pt[], t: number): Pt {
    const u = 1 - t
    return [0, 1].map(k => u * u * u * c[0][k] + 3 * u * u * t * c[1][k] + 3 * u * t * t * c[2][k] + t * t * t * c[3][k]) as Pt
  }
  // 0 at 1 kbit/s, 1 at 1 Gbit/s.
  const level = (r: number) => Math.min(1, Math.max(0, Math.log10(Math.max(r, 1) / 1e3) / 6))

  // The dots are drawn outside Svelte: a few dozen circles moved every frame.
  let layer: SVGGElement
  type Flow = { phase: number; speed: number; dots: SVGCircleElement[] }
  const flows = new Map<string, Flow>()
  let current: Edge[] = []
  $effect(() => { current = edges })

  function frame(dt: number) {
    const seen = new Set<string>()
    for (const e of current) {
      for (const dir of ['down', 'up'] as const) {
        const key = `${e.id}:${dir}`
        const rate = e.state === 'up' ? e[dir] : 0
        const lv = rate >= 1e3 ? level(rate) : -1
        let f = flows.get(key)
        if (!f) { if (lv < 0) continue; f = { phase: Math.random(), speed: 0, dots: [] }; flows.set(key, f) }
        seen.add(key)
        const want = lv < 0 ? 0 : 1 + Math.round(lv * 2)
        const target = lv < 0 ? 0 : 0.12 + lv * 0.5 // trips per second
        f.speed += (target - f.speed) * Math.min(1, dt * 3)
        f.phase = (f.phase + f.speed * dt) % 1
        while (f.dots.length < want) {
          const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle')
          c.setAttribute('r', '2.4'); c.setAttribute('class', `dot ${dir}`)
          layer.appendChild(c); f.dots.push(c)
        }
        while (f.dots.length > want) f.dots.pop()!.remove()
        const c = ctrl(e)
        f.dots.forEach((el, k) => {
          let t = (f!.phase + k / f!.dots.length) % 1
          if (dir === 'up') t = 1 - t
          const [x, y] = at(c, t)
          el.setAttribute('cx', x.toFixed(1)); el.setAttribute('cy', y.toFixed(1))
          el.setAttribute('opacity', Math.min(1, t * 8, (1 - t) * 8).toFixed(2))
        })
      }
    }
    for (const [k, f] of flows) if (!seen.has(k)) { f.dots.forEach(d => d.remove()); flows.delete(k) }
  }

  onMount(() => {
    let raf = 0, last = performance.now()
    const clearDots = () => { for (const f of flows.values()) f.dots.forEach(d => d.remove()); flows.clear() }
    const hasTraffic = () => current.some(e => e.state === 'up' && (e.down >= 1e3 || e.up >= 1e3))
    const tick = (now: number) => {
      raf = 0
      if (prefersReducedMotion.current || document.hidden) { clearDots(); return }
      const dt = Math.min(0.1, (now - last) / 1000)
      last = now
      frame(dt)
      if (flows.size > 0 || hasTraffic()) raf = requestAnimationFrame(tick)
    }
    const start = () => {
      if (raf || prefersReducedMotion.current || document.hidden) return
      if (!hasTraffic() && flows.size === 0) return
      last = performance.now()
      raf = requestAnimationFrame(tick)
    }
    const stop = () => { if (raf) { cancelAnimationFrame(raf); raf = 0 } }
    const onVis = () => { if (document.hidden) { stop(); clearDots() } else start() }
    document.addEventListener('visibilitychange', onVis)
    const kick = setInterval(start, 1000)
    start()
    return () => { stop(); clearDots(); clearInterval(kick); document.removeEventListener('visibilitychange', onVis) }
  })

  let tip = $state<{ x: number; y: number; text: string } | null>(null)
  const show = (x: number, y: number, text: string) => (tip = { x, y, text })
  const hide = () => (tip = null)
  // Names are cut to the room they have, measured in the page's font.
  const ctx = typeof document === 'undefined' ? null : document.createElement('canvas').getContext('2d')
  let cachedFont = ''
  function fit(s: string, px: number): string {
    if (!ctx) return s
    if (!cachedFont) cachedFont = `600 12.5px ${getComputedStyle(document.body).fontFamily}`
    ctx.font = cachedFont
    if (ctx.measureText(s).width <= px) return s
    let t = s
    while (t.length > 1 && ctx.measureText(t + '…').width > px) t = t.slice(0, -1)
    return t.trimEnd() + '…'
  }
  const tipAlign = $derived(tip ? (tip.x < 120 ? 'left' : tip.x > W - 120 ? 'right' : 'center') : 'center')
  const totalDown = $derived(online.reduce((s, w) => s + w.rx_bps, 0))
  const totalUp = $derived(online.reduce((s, w) => s + w.tx_bps, 0))
</script>

<div class="graph" class:still={prefersReducedMotion.current}><div class="plot">
  <svg viewBox="0 0 {W} {H}" role="group" aria-label="Live network map">
    {#each edges as e (e.id)}
      {@const lv = e.state === 'up' ? level(e.down + e.up) : 0}
      <path class="edge {e.state}" class:busy={e.state === 'up' && e.down + e.up >= 1e3} style="--lv:{lv}" d={path(e)} />
      <path class="hit" d={path(e)} role="presentation"
        onmouseenter={() => { const [x, y] = at(ctrl(e), 0.5); show(x, y, e.tip) }} onmouseleave={hide} />
    {/each}
    <g bind:this={layer} class="dots"></g>

    <g class="node" role="img" aria-label="Internet · {online.length} of {wans.length} lines up · ↓ {bps(totalDown)} ↑ {bps(totalUp)}"
      onmouseenter={() => show(X.net, H / 2 - 24, `Internet · ↓ ${bps(totalDown)} ↑ ${bps(totalUp)}`)} onmouseleave={hide}
     >
      <circle class="disc" cx={X.net} cy={H / 2} r={HW.net} />
      <svg x={X.net - 11} y={H / 2 - 11} width="22" height="22" class="ico"><SectionIcon name="globe" size={21} /></svg>
      <text class="cap" x={X.net} y={H / 2 + 38}>Internet</text>
    </g>

    {#each wans as w, i}
      {@const y = ys(wans.length, i)}
      {@const t = w.state === 'up' ? `${w.name} · ↓ ${bps(w.rx_bps)} ↑ ${bps(w.tx_bps)} · ${w.latency_ms.toFixed(1)} ms` : `${w.name} · ${w.state}`}
      <g class="node" role="img" aria-label={t} onmouseenter={() => show(X.wan, y - 18, t)} onmouseleave={hide}>
        <rect class="pill {w.state}" x={X.wan - HW.wan} y={y - 15} width={HW.wan * 2} height="30" rx="15" />
        <circle class="led {w.state}" cx={X.wan - HW.wan + 15} cy={y} r="3.5" />
        <text class="lbl" x={X.wan - HW.wan + 25} y={y + 4.5}>{fit(w.name, HW.wan * 2 - 34)}</text>
      </g>
    {/each}

    <g class="node" role="img" aria-label="{status.system.hostname} · CPU {status.system.cpu_pct.toFixed(0)}%"
      onmouseenter={() => show(X.router, H / 2 - 24, `${status.system.hostname} · CPU ${status.system.cpu_pct.toFixed(0)}%`)} onmouseleave={hide}
     >
      <rect class="box" x={X.router - HW.router} y={H / 2 - 20} width={HW.router * 2} height="40" rx="11" />
      <circle class="led up" cx={X.router - HW.router + 13} cy={H / 2} r="3" />
      <image href={theme.resolved === 'dark' ? '/logo-dark-64.png' : '/logo-64.png'} x={X.router - 11} y={H / 2 - 11} width="22" height="22" />
      <text class="cap" x={X.router} y={H / 2 + 37}>{fit(status.system.hostname, 150)}</text>
    </g>

    {#each nets as n, j}
      {@const y = ys(nets.length, j)}
      <g class="node" role="img" aria-label={n.tip} onmouseenter={() => show(X.lan, y - 18, n.tip)} onmouseleave={hide}>
        <rect class="pill net" x={X.lan - HW.lan} y={y - 15} width={HW.lan * 2} height="30" rx="15" />
        <text class="lbl" x={X.lan - HW.lan + 12} y={y + 4.5}>{fit(n.name, HW.lan * 2 - 34 - String(n.count).length * 7)}</text>
        <svg x={X.lan + HW.lan - 26 - String(n.count).length * 7} y={y - 6} width="12" height="12" class="sic"><Icon name={n.id === 'wg' ? 'key' : 'devices'} size={12} stroke={2} /></svg>
        <text class="sub" x={X.lan + HW.lan - 11} y={y + 4.5}>{n.count}</text>
      </g>
    {/each}
  </svg>
  {#if tip}
    <div class="tip {tipAlign}" style="left:{Math.max(4, Math.min(96, (tip.x / W) * 100))}%; top:{(tip.y / H) * 100}%">{tip.text}</div>
  {/if}
</div></div>

<style>
  .graph { padding: 14px 18px 4px; }
  .plot { position: relative; }
  svg { display: block; width: 100%; height: auto; overflow: visible; }
  .edge { fill: none; stroke: var(--track); stroke-width: 2; }
  .edge.up.busy { stroke: var(--accent-line); }
  .still .edge.up.busy { stroke: var(--accent); stroke-opacity: calc(0.35 + var(--lv) * 0.65); stroke-width: calc(2px + var(--lv) * 2px); }
  .edge.down { stroke: var(--red); stroke-dasharray: 5 5; stroke-opacity: .7; }
  .edge.connecting { stroke: var(--amber); stroke-dasharray: 5 5; stroke-opacity: .8; }
  .edge.idle { stroke-dasharray: 2 4; }
  .hit { fill: none; stroke: transparent; stroke-width: 14; pointer-events: stroke; }
  .dots :global(.dot) { pointer-events: none; }
  .dots :global(.dot.down) { fill: var(--chart-rx); filter: drop-shadow(0 0 2.5px var(--chart-rx)); }
  .dots :global(.dot.up) { fill: var(--chart-tx); filter: drop-shadow(0 0 2.5px var(--chart-tx)); }
  .node { outline: none; cursor: default; }
  .node:hover .pill, .node:hover .box { stroke: var(--accent-line); }
  .disc { fill: var(--accent-soft); stroke: var(--accent-line); }
  .ico { color: var(--accent-text); }
  .box { fill: var(--card-2); stroke: var(--border-2); transition: stroke .14s; }
  .pill { fill: var(--card); stroke: var(--border-2); transition: stroke .14s; }
  .pill.down { stroke: var(--red); stroke-opacity: .6; }
  .pill.connecting { stroke: var(--amber); }
  .led { fill: var(--dim); }
  .led.up { fill: var(--green); filter: drop-shadow(0 0 2px var(--green)); }
  .led.down { fill: var(--red); }
  .led.connecting { fill: var(--amber); }
  .lbl { font-size: 12.5px; font-weight: 600; fill: var(--text); }
  .sic { color: var(--dim); }
  .sub { font-size: 11.5px; fill: var(--muted); text-anchor: end; font-variant-numeric: tabular-nums; }
  .cap { font-size: 12.5px; font-weight: 600; fill: var(--text); text-anchor: middle; }
  .tip { position: absolute; transform: translate(-50%, calc(-100% + 6px)); margin-top: 14px; padding: 6px 10px; border-radius: 8px; background: var(--card); border: 1px solid var(--border-2); color: var(--text); box-shadow: var(--shadow-lg);
    font-size: 12px; white-space: nowrap; pointer-events: none; z-index: 5; font-variant-numeric: tabular-nums; }
  .tip.left { transform: translate(0, calc(-100% + 6px)); }
  .tip.right { transform: translate(-100%, calc(-100% + 6px)); }
</style>
