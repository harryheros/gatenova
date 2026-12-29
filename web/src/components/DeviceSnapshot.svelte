<script lang="ts">
  import Modal from './Modal.svelte'
  import { app } from '../lib/store.svelte'
  import { deviceName, stateName } from '../lib/devices'
  import { get } from '../lib/api'
  import { bytes, bps, clock } from '../lib/format'
  import type { Device, ConnState, LogEntry, DeviceDNSActivity } from '../lib/types'

  let { device, onclose, onmanage, action }: {
    device: Device; onclose: () => void; onmanage?: () => void; action: string
  } = $props()

  type Tab = 'overview' | 'dns' | 'connections'
  let tab = $state<Tab>('overview')

  const addresses = $derived([device.ip, ...(device.ipv6 ?? [])].filter(Boolean))
  const network = $derived(app.rs?.running.lans.find(l => l.id === device.lan)?.name ?? device.lan)
  const quarantined = $derived((app.rs?.running.firewall.quarantined ?? []).some(m => m.toLowerCase() === device.mac.toLowerCase()))
  const rows = $derived([
    { name: 'Today', usage: device.today }, { name: '7 days', usage: device.week }, { name: '30 days', usage: device.month }
  ])

  let connBusy = $state(false)
  let conns = $state<ConnState[] | null>(null)
  let logs = $state<LogEntry[] | null>(null)
  let sampled = $state(false)
  let connAsOf = $state('')

  let dnsBusy = $state(false)
  let dnsAct = $state<DeviceDNSActivity | null>(null)
  let dnsErr = $state('')
  let dnsAsOf = $state('')

  async function refreshConnections() {
    if (connBusy || !addresses.length) return
    connBusy = true
    const match = (r: { src: string; dst: string }) => addresses.includes(r.src) || addresses.includes(r.dst)
    const [c, l] = await Promise.allSettled([
      get<{ rows: ConnState[]; total: number }>('/v1/diag/states'),
      get<LogEntry[]>('/v1/firewall/log')
    ])
    const states = c.status === 'fulfilled' ? c.value : null
    conns = states?.rows?.filter(match) ?? null
    sampled = !!states && (states.rows?.length ?? 0) < states.total
    logs = l.status === 'fulfilled' ? l.value?.filter(match) ?? null : null
    connAsOf = new Date().toLocaleTimeString()
    connBusy = false
  }

  async function refreshDNS() {
    if (dnsBusy || !device.mac) return
    dnsBusy = true
    dnsErr = ''
    const q = new URLSearchParams({ mac: device.mac })
    if (device.lan) q.set('lan', device.lan)
    try {
      dnsAct = await get<DeviceDNSActivity>('/v1/devices/dns?' + q)
      dnsAsOf = new Date().toLocaleTimeString()
    } catch (e: any) {
      dnsAct = null
      dnsErr = e?.message ?? 'DNS activity unavailable.'
    } finally {
      dnsBusy = false
    }
  }

  $effect(() => {
    if (tab === 'dns' && !dnsAsOf && !dnsErr && !dnsBusy) void Promise.resolve().then(refreshDNS)
    if (tab === 'connections' && !connAsOf && !connBusy && addresses.length) void Promise.resolve().then(refreshConnections)
  })
</script>

<Modal title={deviceName(device)} {onclose}>
  <div class="snap">
    <div class="seg" role="tablist" aria-label="Device details">
      <button type="button" role="tab" aria-selected={tab === 'overview'} class:on={tab === 'overview'} onclick={() => (tab = 'overview')}>Overview</button>
      <button type="button" role="tab" aria-selected={tab === 'dns'} class:on={tab === 'dns'} onclick={() => (tab = 'dns')}>DNS</button>
      <button type="button" role="tab" aria-selected={tab === 'connections'} class:on={tab === 'connections'} onclick={() => (tab = 'connections')}>Connections</button>
    </div>

    {#if tab === 'overview'}
      <div class="row wrap">
        <b>{network}</b>
        <span class="badge">{stateName(device)}</span>
        {#if quarantined}<span class="badge red">Quarantined</span>{/if}
        {#if device.paused}<span class="badge amber">Paused</span>{/if}
        {#if device.static}<span class="badge">Fixed IP</span>{/if}
      </div>
      <div class="muted mono">
        {addresses.join(' · ') || 'No address'}<br />
        {device.mac} {device.vendor || ''}
      </div>
      {#if device.custom_name && device.hostname && device.custom_name !== device.hostname}
        <div class="meta-line"><span class="muted">Hostname</span><span class="mono">{device.hostname}</span></div>
      {/if}
      {#if device.notes}
        <div class="notes">{device.notes}</div>
      {/if}
      <div class="figures">
        {#each rows as r}
          <div><span>{r.name}</span><b>{r.usage ? bytes(r.usage.rx + r.usage.tx) : '—'}</b></div>
        {/each}
      </div>
      <div class="muted">Rate when opened · ↓ {bps(device.rx_bps)} · ↑ {bps(device.tx_bps)}</div>

    {:else if tab === 'dns'}
      <div class="row wrap">
        <b>DNS activity</b>
        {#if dnsAct?.group}<span class="badge">{dnsAct.group}</span>{/if}
        {#if dnsAsOf}<span class="muted">{dnsAsOf}</span>{/if}
        <button type="button" class="btn sm" disabled={dnsBusy} onclick={refreshDNS}>{dnsBusy ? 'Loading…' : 'Refresh'}</button>
      </div>
      <p>Kept in memory only. Counts and blocked domains clear on restart or when an IP address is reassigned.</p>

      {#if dnsErr}
        <p class="warn">{dnsErr}</p>
      {:else if !dnsAct}
        <p>Loading DNS activity…</p>
      {:else if !dnsAct.available}
        <p>{dnsAct.reason || 'DNS activity is not available for this device right now.'}</p>
      {:else}
        <div class="figures">
          <div><span>Queries</span><b>{dnsAct.queries.toLocaleString()}</b></div>
          <div><span>Blocked</span><b>{dnsAct.blocked.toLocaleString()}</b></div>
          <div><span>CNAME blocked</span><b>{dnsAct.blocked_cname.toLocaleString()}</b></div>
        </div>
        {#if dnsAct.since || dnsAct.last_seen}
          <div class="muted small">
            {#if dnsAct.since}Since {clock(dnsAct.since)}{/if}
            {#if dnsAct.since && dnsAct.last_seen} · {/if}
            {#if dnsAct.last_seen}Last query {clock(dnsAct.last_seen)}{/if}
          </div>
        {/if}

        <h4>Top blocked domains</h4>
        {#if dnsAct.top_blocked.length > 0}
          {#each dnsAct.top_blocked as item}
            <div class="entry"><span class="mono">{item.name}</span><span>{item.count.toLocaleString()}</span></div>
          {/each}
        {:else if !dnsAct.filtering_enabled}
          <p>DNS filtering is off, so no domains are being blocked.</p>
        {:else}
          <p>No blocked domains recorded for this device in the current interval.</p>
        {/if}
      {/if}

      {#if dnsAct?.notes?.length}
        <div class="caveats">
          {#each dnsAct.notes as note}
            <p>{note}</p>
          {/each}
        </div>
      {/if}

    {:else}
      {#if addresses.length}
        <div class="row wrap">
          <b>Connections &amp; firewall log</b>
          <span class="muted">{connAsOf}</span>
          <button type="button" class="btn sm" disabled={connBusy} onclick={refreshConnections}>{connBusy ? 'Loading…' : 'Refresh'}</button>
        </div>
        <p>Looked up by address. An older entry may be from another device that had it.</p>
        {#if connAsOf}
          <h4>Connections {sampled ? '· partial list' : ''}</h4>
          {#if conns === null}<p>Connections unavailable.</p>
          {:else}
            {#each conns.slice(0, 8) as c}
              <div class="entry"><span>{c.proto.toUpperCase()} · {addresses.includes(c.src) ? 'To' : 'From'} {addresses.includes(c.src) ? c.dst : c.src}</span>
                <span>{c.dport ? 'Port ' + c.dport : c.state}</span></div>
            {:else}<p>No connections found.</p>{/each}
            {#if conns.length > 8}<p>8 of {conns.length} shown.</p>{/if}
          {/if}
          <h4>Recent firewall log</h4>
          {#if logs === null}<p>Firewall log unavailable.</p>
          {:else}
            {#each logs.slice(0, 5) as l}
              <div class="entry"><span>{l.action || 'Logged'} · {l.rule}</span><span>{clock(l.time)}</span></div>
            {:else}<p>Nothing in the recent log.</p>{/each}
          {/if}
        {/if}
      {:else}
        <p>No active IP address recorded for this device.</p>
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
  .entry span:last-child {flex:none;color:var(--muted);font-variant-numeric:tabular-nums}
  .meta-line {display:flex; gap:10px; align-items:baseline; font-size:12.5px}
  .notes {background:var(--card-2); border:1px solid var(--border); border-radius:8px; padding:8px 10px; font-size:12.5px; color:var(--text)}
  .caveats {display:grid; gap:4px; border-top:1px solid var(--border); padding-top:8px}
  .warn {color:var(--amber-text)}
  .small {font-size:12px}
  h4 {margin:4px 0 0;font-size:13px}
</style>
