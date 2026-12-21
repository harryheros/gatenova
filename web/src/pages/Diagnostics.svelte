<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { app, toast, ask, readOnly } from '../lib/store.svelte'
  import { get, post } from '../lib/api'
  import { ifName, wanIfName } from '../lib/net'
  import type { ConnState, Neighbor, CaptureResult } from '../lib/types'
  import Tabs from '../components/Tabs.svelte'
  import Icon from '../components/Icon.svelte'

  let tab = $state('ping')
  const tabs = [
    { id: 'ping', label: 'Ping' },
    { id: 'trace', label: 'Traceroute' },
    { id: 'dns', label: 'DNS Lookup' },
    { id: 'capture', label: 'Packet Capture' },
    { id: 'states', label: 'States' },
    { id: 'neigh', label: 'ARP / NDP' },
    { id: 'routes', label: 'Routes' },
  ]

  let host = $state('1.1.1.1')
  let count = $state(4)
  let via = $state('')
  let out = $state('')
  let busy = $state(false)
  let tableLoading = $state(false)
  let lookup = $state<{ addrs: string[]; time_ms: number; error?: string } | null>(null)
  let states = $state<ConnState[]>([])
  let total = $state(0)
  let sq = $state('')
  let neigh = $state<Neighbor[]>([])

  // Packet capture state
  const captureIfs = $derived.by(() => {
    const r = app.rs!.running
    const list: { ifname: string; label: string }[] = []
    for (const w of r.wans) {
      const nm = wanIfName(w)
      list.push({ ifname: nm, label: `${w.name} (${nm})` })
    }
    for (const l of r.lans) {
      const nm = ifName(l)
      list.push({ ifname: nm, label: `${l.name} (${nm})` })
    }
    if (r.wireguard.enabled) list.push({ ifname: 'wg0', label: 'WireGuard (wg0)' })
    return list
  })
  let capIf = $state('')
  let capProto = $state('any')
  let capHost = $state('')
  let capPort = $state('')
  let capSecs = $state(5)
  let capLimit = $state(200)
  let capRes = $state<CaptureResult | null>(null)
  $effect(() => { if (!capIf && captureIfs.length) capIf = captureIfs[0].ifname })

  async function runCapture(e: Event) {
    e.preventDefault()
    if (!capIf || readOnly()) return
    busy = true; capRes = null
    try {
      capRes = await post<CaptureResult>('/v1/diag/capture', {
        interface: capIf,
        protocol: capProto,
        host: capHost.trim(),
        port: capPort.trim() ? Number(capPort) : 0,
        seconds: Number(capSecs) || 5,
        limit: Number(capLimit) || 200,
      })
    } catch (err) { toast('err', (err as Error).message) }
    finally { busy = false }
  }

  function downloadPCAP() {
    if (!capRes) return
    const bin = atob(capRes.pcap)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    const blob = new Blob([bytes], { type: 'application/vnd.tcpdump.pcap' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = capRes.filename
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  }

  async function run(kind: string) {
    const h = host.trim()
    if (!h) return
    busy = true; out = ''; lookup = null
    try {
      if (kind === 'ping') out = (await post<{ output: string }>('/v1/diag/ping', { host: h, count: Number(count), wan: via })).output
      if (kind === 'trace') out = (await post<{ output: string }>('/v1/diag/traceroute', { host: h })).output
      if (kind === 'dns') lookup = await post('/v1/diag/lookup', { name: h })
    } catch (e) { out = (e as Error).message } finally { busy = false }
  }
  async function loadTab(t: string) {
    tableLoading = true
    try {
      if (t === 'states') { const r = await get<{ rows: ConnState[]; total: number }>('/v1/diag/states'); states = r.rows; total = r.total }
      if (t === 'neigh') neigh = await get<Neighbor[]>('/v1/diag/neighbors')
      if (t === 'routes') out = (await get<{ output: string }>('/v1/diag/routes')).output
    } catch (e) { toast('err', (e as Error).message) }
    finally { tableLoading = false }
  }
  $effect(() => {
    if (tab === 'states' || tab === 'neigh' || tab === 'routes') loadTab(tab)
    if (tab === 'dns' && host === '1.1.1.1') host = 'example.com'
    if ((tab === 'ping' || tab === 'trace') && host === 'example.com') host = '1.1.1.1'
    if (tab !== 'routes') out = ''
  })
  const shownStates = $derived.by(() => {
    const q = sq.trim().toLowerCase()
    if (!q) return states
    return states.filter(s => [s.src, s.sport, s.dst, s.dport, s.proto, s.state, s.nat].some(v => v?.toLowerCase().includes(q)))
  })
  let killingKey = $state('')
  async function killState(s: ConnState) {
    if (readOnly()) return
    const label = `${s.proto.toUpperCase()} ${s.src}:${s.sport} → ${s.dst}:${s.dport}`
    if (!(await ask('Disconnect active flow', `Immediately terminate ${label}?`, 'Disconnect', true))) return
    const key = `${s.proto}|${s.src}|${s.sport}|${s.dst}|${s.dport}`
    killingKey = key
    try {
      await post('/v1/diag/states/kill', { proto: s.proto, src: s.src, dst: s.dst, sport: s.sport, dport: s.dport })
      toast('ok', `Terminated ${s.src}:${s.sport} → ${s.dst}:${s.dport}`)
      await loadTab('states')
    } catch (e) {
      toast('err', (e as Error).message)
    } finally {
      killingKey = ''
    }
  }
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />Diagnostics</h1><p>Network troubleshooting tools, packet capture, and live system tables.</p></div></div>
  <Tabs {tabs} bind:active={tab} />

  {#if tab === 'ping' || tab === 'trace' || tab === 'dns'}
    <form class="card card-pad bar" onsubmit={(e) => { e.preventDefault(); run(tab) }}>
      <div class="field grow"><label for="h">{tab === 'dns' ? 'Hostname' : 'Host or IP'}</label><input id="h" class="input mono" bind:value={host} required /></div>
      {#if tab === 'ping'}
        <div class="field"><label for="c">Count</label><input id="c" class="input narrow" type="number" min="1" max="10" bind:value={count} /></div>
        <div class="field"><label for="v">WAN</label><select id="v" class="input" bind:value={via}><option value="">Default route</option>{#each app.rs!.running.wans.filter(w => w.enabled) as w}<option value={w.id}>{w.name}</option>{/each}</select></div>
      {/if}
      <button class="btn primary" disabled={busy || !host.trim()}>{busy ? 'Running…' : 'Run'}</button>
    </form>
    {#if tab === 'dns' && lookup}
      <div class="card card-pad sp">
        {#if lookup.error}<span class="bad">{lookup.error}</span>{:else}
          <div class="muted">Resolved in {lookup.time_ms} ms</div>
          {#each lookup.addrs as a}<div class="mono addr">{a}</div>{/each}{/if}
      </div>
    {:else if out}<pre class="out sp">{out}</pre>{/if}
  {:else if tab === 'capture'}
    {#if readOnly()}
      <div class="callout"><Icon name="info" /><div>Administrator access is required to capture live network packets.</div></div>
    {:else}
      <form class="card card-pad stack" onsubmit={runCapture}>
        <div class="capgrid">
          <div class="field"><label for="ci">Interface</label>
            <select id="ci" class="input" bind:value={capIf}>
              {#each captureIfs as x}<option value={x.ifname}>{x.label}</option>{/each}
            </select>
          </div>
          <div class="field"><label for="cp">Protocol</label>
            <select id="cp" class="input" bind:value={capProto}>
              <option value="any">Any</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
            </select>
          </div>
          <div class="field"><label for="ch">Host IP (optional)</label><input id="ch" class="input mono" placeholder="192.168.1.50" bind:value={capHost} /></div>
          <div class="field"><label for="cpt">Port (optional)</label><input id="cpt" class="input mono" type="number" min="1" max="65535" placeholder="Any" bind:value={capPort} /></div>
          <div class="field"><label for="cs">Duration (s)</label><input id="cs" class="input" type="number" min="1" max="30" bind:value={capSecs} /></div>
          <div class="field"><label for="cl">Max packets</label><input id="cl" class="input" type="number" min="1" max="2000" bind:value={capLimit} /></div>
        </div>
        <div class="row wrap">
          <span class="muted small capnote">Captures bounded traffic on the chosen interface and exports a standard Wireshark-compatible <span class="mono">.pcap</span> file (up to 30 seconds or 8 MiB).</span>
          <button class="btn primary" disabled={busy || !capIf}>{busy ? `Capturing (${capSecs}s)…` : 'Start capture'}</button>
        </div>
      </form>
      {#if capRes}
        <div class="row sp wrap">
          <span class="muted">{capRes.count} {capRes.count === 1 ? 'packet' : 'packets'} captured on <span class="mono">{capRes.interface}</span>{capRes.truncated ? ' (buffer limit reached)' : ''}{capRes.packets.length > 200 ? ' · showing first 200' : ''}</span>
          <div class="grow"></div>
          <button class="btn primary sm" disabled={!capRes.count} onclick={downloadPCAP}><Icon name="download" size={15} />Download .pcap</button>
        </div>
        <div class="card table-wrap sp1">
          <table class="t tcards" use:labels>
            <thead><tr><th>Time</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Bytes</th><th>Info</th></tr></thead>
            <tbody>
              {#each capRes.packets.slice(0, 200) as p}
                <tr>
                  <td class="mono muted nowrap">{p.time}</td>
                  <td><span class="badge">{p.proto}</span></td>
                  <td class="mono">{p.src}</td>
                  <td class="mono">{p.dst}</td>
                  <td class="mono muted">{p.length}</td>
                  <td class="mono muted">{p.info || '—'}</td>
                </tr>
              {:else}
                <tr><td colspan="6" class="empty">No matching packets captured during the window.</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    {/if}
  {:else if tab === 'states'}
    <div class="row sp0 wrap"><span class="muted">{total} connections tracked{states.length < total ? `, showing ${states.length}` : ''}</span><div class="grow"></div>
      <div class="search"><Icon name="search" size={16} /><input class="input" placeholder="Filter by address, port, or protocol" bind:value={sq} /></div>
      <button class="btn" disabled={tableLoading} onclick={() => loadTab('states')}><Icon name="refresh" size={16} />Refresh</button></div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>Protocol</th><th>Source</th><th>Destination</th><th>State</th><th>NAT</th>{#if !readOnly()}<th></th>{/if}</tr></thead>
        <tbody>{#each shownStates as s}
          {@const sk = `${s.proto}|${s.src}|${s.sport}|${s.dst}|${s.dport}`}
          <tr><td>{s.proto.toUpperCase()}</td><td class="mono">{s.src}:{s.sport}</td><td class="mono">{s.dst}:{s.dport}</td><td>{s.state || '—'}</td><td class="mono muted">{s.nat ?? '—'}</td>
            {#if !readOnly()}
              <td class="actions"><button type="button" class="btn ghost sm drop-btn" disabled={killingKey === sk} onclick={() => killState(s)}>{killingKey === sk ? 'Dropping…' : 'Drop'}</button></td>
            {/if}
          </tr>
        {:else}<tr><td colspan={readOnly() ? 5 : 6} class="empty">{tableLoading ? 'Loading…' : 'No matching connections.'}</td></tr>{/each}</tbody></table>
    </div>
  {:else if tab === 'neigh'}
    <div class="row sp0"><div class="grow"></div><button class="btn" disabled={tableLoading} onclick={() => loadTab('neigh')}><Icon name="refresh" size={16} />Refresh</button></div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>IP address</th><th>MAC address</th><th>Interface</th><th>State</th></tr></thead>
        <tbody>{#each neigh as n}<tr><td class="mono">{n.ip}</td><td class="mono">{n.mac}</td><td class="mono">{n.dev}</td><td><span class="badge" class:green={n.state === 'REACHABLE'}>{n.state}</span></td></tr>
        {:else}<tr><td colspan="4" class="empty">{tableLoading ? 'Loading…' : 'No neighbor entries.'}</td></tr>{/each}</tbody></table>
    </div>
  {:else if tab === 'routes'}
    <div class="row sp0"><div class="grow"></div><button class="btn" disabled={tableLoading} onclick={() => loadTab('routes')}><Icon name="refresh" size={16} />Refresh</button></div>
    <pre class="out">{tableLoading && !out ? 'Loading…' : out}</pre>
  {/if}
</div>

<style>
  .bar { display: flex; gap: 14px; align-items: flex-end; flex-wrap: wrap; }
  .bar > .grow { flex: 1 1 240px; }
  .capgrid { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 12px; }
  .capnote { flex: 1 1 260px; min-width: 0; }
  .narrow { width: 92px; }
  .sp { margin-top: 16px; }
  .sp1 { margin-top: 10px; }
  .sp0 { margin-bottom: 12px; }
  .addr { padding: 6px 0; font-size: 14px; overflow-wrap: anywhere; }
  .search { position: relative; }
  .search :global(svg) { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--dim); pointer-events: none; }
  .search .input { padding-left: 34px; width: 280px; }
  .drop-btn { color: var(--red-text); }
  .drop-btn:hover:not(:disabled) { background: var(--red-soft); color: var(--red-text); }
  @media (max-width: 640px) {
    .bar > .grow { flex-basis: 100%; }
    .bar > .btn { flex: 1; }
    .search, .search .input { width: 100%; }
  }
</style>
