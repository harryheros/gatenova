<script lang="ts">
  // One device in "Using the internet now": its rates glide to each new
  // measurement (instantly with reduced motion).
  import { Tween, prefersReducedMotion } from 'svelte/motion'
  import { cubicOut } from 'svelte/easing'
  import { bps } from '../lib/format'
  import { kind } from '../lib/devices'
  import type { Device } from '../lib/types'
  import Icon from './Icon.svelte'

  let { d, scale }: { d: Device; scale: number } = $props()
  const motion = () => ({ duration: prefersReducedMotion.current ? 0 : 300, easing: cubicOut })
  const rx = new Tween(0, motion())
  const tx = new Tween(0, motion())
  $effect(() => { rx.set(d.rx_bps, motion()); tx.set(d.tx_bps, motion()) })
  const denom = $derived(Math.max(1, scale, rx.current + tx.current))
  const rxPct = $derived(Math.min(100, Math.max(0, (rx.current / denom) * 100)))
  const txPct = $derived(Math.min(100 - rxPct, Math.max(0, (tx.current / denom) * 100)))
</script>

<span class="dic"><Icon name={kind(d)} size={17} /></span>
<div class="who">
  <div class="nm"><b title={d.hostname ? `${d.hostname} · ${d.ip}` : d.mac}>{d.hostname || d.ip}</b>
    <span class="rt"><span class="d">↓ {bps(rx.current)}</span><span class="u">↑ {bps(tx.current)}</span></span></div>
  <div class="bar" aria-hidden="true">
    <i class="d" style="width:{rxPct}%"></i><i class="u" style="width:{txPct}%"></i>
  </div>
</div>

<style>
  .dic { width: 32px; height: 32px; flex: none; border-radius: 9px; display: grid; place-items: center; background: var(--card-2); color: var(--muted); }
  .who { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 6px; }
  .nm { display: flex; align-items: baseline; gap: 10px; font-size: 13.5px; }
  .nm b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .rt { margin-left: auto; display: inline-flex; gap: 10px; white-space: nowrap; font-size: 12.5px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .rt .d { color: var(--text); }
  .bar { display: flex; gap: 1.5px; height: 6px; border-radius: 3px; background: var(--track); overflow: hidden; }
  .bar i { display: block; height: 100%; }
  .bar i.d { background: var(--chart-rx); }
  .bar i.u { background: var(--chart-tx); }
</style>
