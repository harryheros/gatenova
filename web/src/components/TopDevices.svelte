<script lang="ts">
  // Who is using the internet right now: the five busiest devices by their
  // current rate (the agent measures it every 10 seconds). Bars and figures
  // glide to each new measurement; rows move when the order changes.
  import { flip } from 'svelte/animate'
  import { Tween, prefersReducedMotion } from 'svelte/motion'
  import { cubicOut } from 'svelte/easing'
  import { app, go } from '../lib/store.svelte'
  import type { Device } from '../lib/types'
  import Icon from './Icon.svelte'
  import RateRow from './RateRow.svelte'

  let { devices }: { devices: Device[] } = $props()

  const top = $derived(devices
    .filter(d => d.online && d.rx_bps + d.tx_bps >= 1000)
    .sort((a, b) => b.rx_bps + b.tx_bps - (a.rx_bps + a.tx_bps))
    .slice(0, 5))
  const peak = $derived(Math.max(1, ...top.map(d => d.rx_bps + d.tx_bps)))
  const motion = () => ({ duration: prefersReducedMotion.current ? 0 : 300, easing: cubicOut })
  const scale = new Tween(1, motion())
  $effect(() => { scale.set(peak, motion()) })

  function openDevice(d: Device) {
    app.deviceQuery = d.hostname || d.ip || d.vendor || d.mac
    go('/status/devices')
  }
</script>

<section class="card top5">
  <div class="card-head">
    <span class="hic"><Icon name="devices" size={18} /></span><h3>Active Internet Usage</h3>
    <a class="link" href="#/status/devices">All devices <Icon name="chevron" size={14} /></a>
  </div>
  {#if top.length}
    <ol>
      {#each top as d (d.mac)}
        <li animate:flip={{ duration: prefersReducedMotion.current ? 0 : 300 }}>
          <button type="button" class="drow" onclick={() => openDevice(d)}>
            <RateRow {d} scale={scale.current} />
          </button>
        </li>
      {/each}
    </ol>
  {:else}
    <p class="empty">No active device traffic.</p>
  {/if}
</section>

<style>
  .top5 { display: flex; flex-direction: column; container-type: inline-size; }
  .hic { display: inline-flex; color: var(--accent-text); }
  ol { list-style: none; margin: 0; padding: 6px 12px 14px; display: flex; flex-direction: column; gap: 4px; }
  .drow { min-width: 0; display: flex; align-items: center; gap: 12px; width: 100%; border: 0; background: none; padding: 6px 8px; border-radius: 10px; cursor: pointer; text-align: left; color: inherit; transition: background .12s; }
  .drow:hover { background: var(--row-hover); }
  .empty { margin: 0; padding: 8px 20px 20px; color: var(--muted); font-size: 13.5px; text-align: left; }
</style>
