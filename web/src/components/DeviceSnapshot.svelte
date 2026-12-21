<script lang="ts">
  import Modal from './Modal.svelte'
  import { app } from '../lib/store.svelte'
  import { deviceName, stateName } from '../lib/devices'
  import { get } from '../lib/api'
  import { bytes, bps, clock } from '../lib/format'
  import type { Device, ConnState, LogEntry } from '../lib/types'

  let { device, onclose, onmanage, action }: {
    device: Device; onclose: () => void; onmanage?: () => void; action: string
  } = $props()
  const addresses = $derived([device.ip, ...(device.ipv6 ?? [])].filter(Boolean))
  const network = $derived(app.rs?.running.lans.find(l => l.id === device.lan)?.name ?? device.lan)
  const rows = $derived([
    { name: 'Today', usage: device.today }, { name: '7 days', usage: device.week }, { name: '30 days', usage: device.month }
  ])
  let busy = $state(false)
  let conns = $state<ConnState[] | null>(null)
  let logs = $state<LogEntry[] | null>(null)
  let sampled = $state(false)
  let asOf = $state('')
  async function refresh() {
    if (busy || !addresses.length) return
    busy = true
    const match = (r: { src: string; dst: string }) => addresses.includes(r.src) || addresses.includes(r.dst)
    const [c, l] = await Promise.allSettled([
      get<{rows: ConnState[]; total: number}>('/v1/diag/states'),
      get<LogEntry[]>('/v1/firewall/log')
    ])
    const states = c.status === 'fulfilled' ? c.value : null
    conns = states?.rows?.filter(match) ?? null
    sampled = !!states && (states.rows?.length ?? 0) < states.total
    logs = l.status === 'fulfilled' ? l.value?.filter(match) ?? null : null
    asOf = new Date().toLocaleTimeString()
    busy = false
  }
  $effect(() => { if (addresses.length) void Promise.resolve().then(refresh) })
</script>

<Modal title={deviceName(device)} {onclose}>
  <div class="snap">
    <div class="row wrap"><b>{network}</b><span class="badge">{stateName(device)}</span>
      {#if device.paused}<span class="badge amber">Paused</span>{/if}
      {#if device.static}<span class="badge">Fixed IP</span>{/if}
    </div>
    <div class="muted mono">{addresses.join(' · ') || 'No address'}<br />{device.mac} {device.vendor || ''}</div>
    <div class="figures">
      {#each rows as r}
        <div><span>{r.name}</span><b>{r.usage ? bytes(r.usage.rx + r.usage.tx) : '—'}</b></div>
      {/each}
    </div>
    <div class="muted">Rate when opened · ↓ {bps(device.rx_bps)} · ↑ {bps(device.tx_bps)}</div>
    {#if addresses.length}
      <div class="row wrap"><b>Activity</b><span class="muted">{asOf}</span>
        <button class="btn sm" disabled={busy} onclick={refresh}>{busy ? 'Loading…' : 'Refresh'}</button>
      </div>
      <p>Looked up by address. An older entry may be from another device that had it.</p>
      {#if asOf}
        <h4>Connections {sampled ? '· partial list' : ''}</h4>
        {#if conns === null}<p>Connections unavailable.</p>
        {:else}
          {#each conns.slice(0, 5) as c}
            <div class="entry"><span>{c.proto.toUpperCase()} · {addresses.includes(c.src) ? 'To' : 'From'} {addresses.includes(c.src) ? c.dst : c.src}</span>
              <span>{c.dport ? 'Port ' + c.dport : c.state}</span></div>
          {:else}<p>No connections found.</p>{/each}
          {#if conns.length > 5}<p>5 of {conns.length} shown.</p>{/if}
        {/if}
        <h4>Recent firewall log</h4>
        {#if logs === null}<p>Firewall log unavailable.</p>
        {:else}
          {#each logs.slice(0, 3) as l}
            <div class="entry"><span>{l.action || 'Logged'} · {l.rule}</span><span>{clock(l.time)}</span></div>
          {:else}<p>Nothing in the recent log.</p>{/each}
        {/if}
      {/if}
    {/if}
  </div>
  {#snippet footer()}
    <button class="btn" onclick={onclose}>Close</button>
    {#if onmanage}<button class="btn primary" onclick={onmanage}>{action}</button>{/if}
  {/snippet}
</Modal>

<style>
  .snap {display:grid; gap:10px; font-size:13px; overflow-wrap:anywhere}
  .figures {display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:7px}
  .figures div {background:var(--card-2); padding:10px; border-radius:10px; border:1px solid var(--border)}
  .figures span,p {font-size:12px; color:var(--muted); margin:0}
  .figures b {display:block; margin-top:4px; font-variant-numeric:tabular-nums}
  .row button {margin-left:auto}
  .entry {display:flex; gap:12px; justify-content:space-between; border-top:1px solid var(--border); padding-top:8px}
  .entry span:last-child {flex:none;color:var(--muted)}
  h4 {margin:4px 0 0;font-size:13px}
</style>
