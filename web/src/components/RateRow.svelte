<script lang="ts">
  // One device in "Using the internet now": its rates glide to each new
  // measurement (instantly with reduced motion).
  import { Tween, prefersReducedMotion } from 'svelte/motion'
  import { cubicOut } from 'svelte/easing'
  import { bps } from '../lib/format'
  import { kind } from '../lib/devices'
  import type { Device } from '../lib/types'
  import Icon from './Icon.svelte'
  import SectionIcon from './SectionIcon.svelte'

  let { d, scale }: { d: Device; scale: number } = $props()
  const motion = () => ({ duration: prefersReducedMotion.current ? 0 : 300, easing: cubicOut })
  const rx = new Tween(0, motion())
  const tx = new Tween(0, motion())
  $effect(() => { rx.set(d.rx_bps, motion()); tx.set(d.tx_bps, motion()) })
  const denom = $derived(Math.max(1, scale, rx.current + tx.current))
  const rxPct = $derived(Math.min(100, Math.max(0, (rx.current / denom) * 100)))
  const txPct = $derived(Math.min(100 - rxPct, Math.max(0, (tx.current / denom) * 100)))
</script>

<span class="dic"><SectionIcon name={kind(d)} size={18} /></span>
<div class="who">
  <div class="nm"><b title={d.hostname ? `${d.hostname} · ${d.ip}` : d.vendor ? `${d.vendor} · ${d.mac}` : d.mac}>{d.hostname || (d.vendor && d.vendor !== 'Private MAC' ? `${d.vendor} (${d.ip})` : d.ip || d.mac)}</b>
    <span class="rt"><span class="d">↓ {bps(rx.current)}</span><span class="u">↑ {bps(tx.current)}</span></span></div>
  <div class="bar" aria-hidden="true">
    <i style="width:{rxPct + txPct}%"></i>
  </div>
</div>

<style>
  .dic { width: 32px; height: 32px; flex: none; border-radius: 9px; display: grid; place-items: center; background: var(--card-2); color: var(--muted); }
  .who { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 6px; }
  /* Name above its rates in a narrow card, beside them in a wide one: chosen
     by the card's width, never by the changing numbers, so rows keep their
     height while the rates tick. */
  .nm { display: flex; flex-direction: column; gap: 1px; font-size: 13.5px; min-width: 0; }
  @container (min-width: 400px) { .nm { flex-direction: row; align-items: baseline; gap: 10px; } .rt { margin-left: auto; } }
  .nm b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .rt { display: inline-flex; gap: 10px; white-space: nowrap; font-size: 12.5px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .rt .d { color: var(--text); }
  /* One bar per device: download and upload together, in one cyan-to-violet light. */
  .bar { height: 5px; border-radius: 3px; background: var(--track); }
  .bar i { display: block; height: 100%; border-radius: 3px; background: linear-gradient(90deg, var(--chart-rx), var(--chart-tx)); }
  :global(:root[data-theme='dark']) .bar i { background: linear-gradient(90deg, #22d3ee, #a78bfa); box-shadow: 0 0 10px rgba(34, 211, 238, 0.5); }
</style>
