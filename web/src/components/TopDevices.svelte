<script lang="ts">
  import SectionIcon from './SectionIcon.svelte'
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
  import { deviceName } from '../lib/devices'

  import DeviceSnapshot from './DeviceSnapshot.svelte'
  let selected = $state<Device | null>(null)
  let { devices }: { devices: Device[] } = $props()

  const active = $derived(devices
    .filter(d => d.online && d.rx_bps + d.tx_bps >= 1000)
    .sort((a, b) => b.rx_bps + b.tx_bps - (a.rx_bps + a.tx_bps))
    .slice(0, 5))
  const top = $derived(active.length ? active : devices.filter(d => d.online).slice(0, 5))
  const peak = $derived(Math.max(1, ...top.map(d => d.rx_bps + d.tx_bps)))
  const motion = () => ({ duration: prefersReducedMotion.current ? 0 : 300, easing: cubicOut })
  const scale = new Tween(1, motion())
  $effect(() => { scale.set(peak, motion()) })

  function openDevice(d: Device) {
    app.deviceQuery = d.mac || d.ip || d.hostname || d.vendor || ''
    go('/status/devices')
  }
</script>

<section class="card top5">
  <div class="card-head">
    <span class="hic"><SectionIcon name="devices" /></span><h3>{active.length ? 'Busiest Devices' : 'Online Devices'}</h3>
    <a class="link" href="#/status/devices">All devices <Icon name="chevron" size={13} /></a>
  </div>
  {#if top.length}
    <ol>
      {#each top as d (d.lan + "/" + d.mac + "/" + d.ip)}
        <li animate:flip={{ duration: prefersReducedMotion.current ? 0 : 300 }}>
          <button type="button" class="drow" onclick={() => selected = d}>
            {#if active.length}
              <RateRow {d} scale={scale.current} />
            {:else}
              <span class="dot green"></span>
              <span class="quiet-name">{deviceName(d)}</span>
              <span class="muted">{d.ip || d.ipv6?.[0] || d.lan}</span>
            {/if}
          </button>
        </li>
      {/each}
    </ol>
  {:else}
    <p class="empty">No devices online. <a href="#/interfaces/lan">Check LAN settings</a></p>
  {/if}
</section>

{#if selected}
  {@const d = selected}
  <DeviceSnapshot device={d} onclose={() => selected = null} onmanage={() => openDevice(d)} action="Open in Devices" />
{/if}

<style>
  .top5 { display: flex; flex-direction: column; container-type: inline-size; }
  .hic { display: inline-flex; color: var(--accent-text); }
  ol { list-style: none; margin: 0; padding: 6px 12px 14px; display: flex; flex-direction: column; gap: 4px; }
  .drow { min-width: 0; display: flex; align-items: center; gap: 12px; width: 100%; border: 0; background: none; padding: 6px 8px; border-radius: 10px; cursor: pointer; text-align: left; color: inherit; transition: background .12s; }
  .drow:hover { background: var(--row-hover); }
  .quiet-name {flex:1; min-width:0;overflow-wrap:anywhere}
  .drow .muted {overflow-wrap:anywhere;min-width:0}
  .empty { margin: 0; padding: 8px 20px 20px; color: var(--muted); font-size: 13.5px; text-align: left; }
</style>
