<script lang="ts">
  import { bps, bytes } from '../lib/format'
  import { app, ask, readOnly, saveCandidate, toast } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { Device, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import { kind, ipNum, deviceName } from '../lib/devices'

  let devices = $state<Device[]>([])
  let loaded = $state(false)
  let q = $state('')
  // The top-bar search hands a device over here, also while this page is
  // already open (the route does not change then, so the page stays).
  $effect(() => { if (app.deviceQuery) { q = app.deviceQuery; app.deviceQuery = '' } })
  let filter = $state<'all' | 'online' | 'offline'>('all')
  let order = $state<'address' | 'usage'>('address')
  let edit = $state<{ d: Device; name: string; ip: string; pin: boolean } | null>(null)
  let errs = $state<FieldError[]>([])

  async function load() {
    try { devices = await get<Device[]>('/v1/devices'); loaded = true } catch { /* keep */ }
  }
  $effect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t) })

  // With a single network the column would say the same on every row.
  const manyLANs = $derived(app.rs!.candidate.lans.length > 1)
  const lanName = (id: string) => app.rs!.candidate.lans.find(l => l.id === id)?.name ?? id

  const safeIpNum = (ip: string) => ip ? ipNum(ip) : Number.MAX_SAFE_INTEGER
  const shown = $derived(
    devices
      .filter(d => filter === 'all' || (filter === 'online') === d.online)
      .filter(d => !q || [d.hostname, d.vendor, d.ip, d.mac, ...(d.ipv6 ?? [])].some(v => v?.toLowerCase().includes(q.toLowerCase())))
      .sort((a, b) => order === 'usage' ? (b.today?.rx ?? 0) + (b.today?.tx ?? 0) - (a.today?.rx ?? 0) - (a.today?.tx ?? 0) : rank[b.state] - rank[a.state] || safeIpNum(a.ip) - safeIpNum(b.ip))
  )
  const onlineCount = $derived(devices.filter(d => d.online).length)
  const quarantinedSet = $derived(new Set((app.rs?.candidate.firewall.quarantined ?? []).map(m => m.toLowerCase())))
  const isQuarantined = (d: Device) => quarantinedSet.has(d.mac.toLowerCase())

  async function toggleQuarantine(d: Device) {
    if (readOnly()) return
    const mac = d.mac.toLowerCase()
    const currently = isQuarantined(d)
    const label = d.hostname || d.vendor || d.ip || d.mac
    if (!currently) {
      if (!(await ask('Quarantine device', `Block ${label} (${mac}) from the internet and other networks? It can still reach GateNova. Open connections are closed when you apply changes.`, 'Quarantine', true))) return
    }
    const fe = await saveCandidate(c => {
      const list = (c.firewall.quarantined ?? []).filter(x => x.toLowerCase() !== mac)
      if (!currently) list.push(mac)
      c.firewall.quarantined = list
    }, currently ? `${label} released from quarantine. Apply changes to restore access.` : `${label} quarantined. Apply changes to block it.`)
    if (fe.length) { toast('err', fe[0].message) }
  }
  const rank: Record<Device['state'], number> = { active: 2, idle: 1, offline: 0 }
  // What each state means, shown on hover.
  const stateHelp: Record<Device['state'], string> = {
    active: 'Responded to GateNova or moved traffic in the last few minutes',
    idle: 'Connected but quiet (seen in the last 30 minutes)',
    offline: 'Not seen in the last 30 minutes',
  }
  const stateName = (d: Device) => d.state[0].toUpperCase() + d.state.slice(1)
  /** The address to show first: IPv4, or the IPv6 of an IPv6-only device. */
  const addr = (d: Device) => d.ip || d.ipv6?.[0] || ''
  const cleanHost = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '')

  function open(d: Device) {
    if (readOnly()) return
    errs = []
    edit = { d, name: d.hostname || '', ip: d.ip, pin: true }
  }
  async function save() {
    if (!edit) return
    const { d, name, ip } = edit
    const li = Math.max(0, app.rs!.candidate.lans.findIndex(l => l.id === d.lan))
    const clean = cleanHost(name)
    errs = await saveCandidate(c => {
      const list = c.lans[li].dhcp.static_leases
      const j = list.findIndex(s => s.mac.toLowerCase() === d.mac.toLowerCase())
      const entry = { mac: d.mac, ip, name: clean }
      if (j >= 0) list[j] = entry; else list.push(entry)
    }, 'Saved. Apply to reserve the address.')
    if (!errs.length) edit = null
  }
  async function unpin(d: Device): Promise<boolean> {
    if (readOnly()) return false
    if (!(await ask('Release fixed IP', `Remove the fixed IP reservation for ${d.hostname || d.ip || d.mac}?`, 'Release'))) return false
    const li = Math.max(0, app.rs!.candidate.lans.findIndex(l => l.id === d.lan))
    const fe = await saveCandidate(c => { c.lans[li].dhcp.static_leases = c.lans[li].dhcp.static_leases.filter(s => s.mac.toLowerCase() !== d.mac.toLowerCase()) })
    return fe.length === 0
  }
  function copy(t: string) { navigator.clipboard?.writeText(t).then(() => toast('ok', 'Copied ' + t)).catch(() => {}) }
</script>

<div class="page">
  <div class="page-head">
    <div><h1>Devices</h1><p>{onlineCount} online · {devices.length} known</p></div>
    <div class="actions">
      <div class="search"><Icon name="search" size={16} /><input class="input" placeholder="Search devices" bind:value={q} /></div>
      <div class="seg" role="group" aria-label="Order">{#each [['address', 'By address'], ['usage', 'By usage']] as [o, l]}<button class:on={order === o} onclick={() => (order = o as typeof order)}>{l}</button>{/each}</div>
      <div class="seg" role="group" aria-label="Status filter">{#each ['all', 'online', 'offline'] as f}<button type="button" class:on={filter === f} onclick={() => (filter = f as typeof filter)}>{f[0].toUpperCase() + f.slice(1)}</button>{/each}</div>
    </div>
  </div>

  <div class="card mlist">
    {#each shown as d (d.mac)}
      <button class="mrow" class:gone={!d.online} disabled={readOnly()} onclick={() => open(d)}>
        <span class="dic"><Icon name={kind(d)} size={18} /></span>
        <span class="mtxt">
          <span class="dn">{deviceName(d)}{#if isQuarantined(d)} <span class="badge red">Quarantined</span>{/if}</span>
          <span class="ms"><span class="dot {d.state}" title={stateHelp[d.state]}></span><span class="mono">{addr(d)}</span>{#if d.hostname && d.vendor}<span>· {d.vendor}</span>{/if}{#if d.static}<span class="fx"><Icon name="pin" size={11} />Fixed</span>{/if}</span>
        </span>
        <span class="mu">{#if d.rx_bps > 0}<span class="live">↓ {bps(d.rx_bps)}</span>{/if}<span class="muted">{bytes(d.today.rx + d.today.tx)} today</span></span>
        {#if !readOnly()}<Icon name="chevron" size={16} />{/if}
      </button>
    {:else}
      <div class="empty">{loaded ? 'No devices match.' : 'Loading…'}</div>
    {/each}
  </div>

  <div class="card table-wrap desk">
    <table class="t">
      <thead><tr><th>Device</th><th>IP address</th><th class="mac">MAC address</th>{#if manyLANs}<th>Network</th>{/if}<th>Speed</th><th>Used today</th><th></th></tr></thead>
      <tbody>
        {#each shown as d (d.mac)}
          <tr class:gone={!d.online}>
            <td>
              <div class="dev">
                <span class="dic"><Icon name={kind(d)} size={18} /></span>
                <div>
                  <div class="dn">{deviceName(d)}{#if isQuarantined(d)} <span class="badge red">Quarantined</span>{/if}</div>
                  <div class="ds"><span class="dot {d.state}" title={stateHelp[d.state]}></span><span title={stateHelp[d.state]}>{stateName(d)}</span>{#if d.static}<span class="fx" title="Always gets this address"><Icon name="pin" size={11} />Fixed</span>{/if}</div>
                </div>
              </div>
            </td>
            <td class="mono addr">{addr(d)}{#each d.ip ? d.ipv6 ?? [] : (d.ipv6 ?? []).slice(1) as a}<br /><span class="muted v6" title={a}>{a}</span>{/each}</td>
            <td class="mono mac"><button class="cp" title="Copy" onclick={() => copy(d.mac)}>{d.mac}</button>{#if d.vendor}<br /><span class="muted vend">{d.vendor}</span>{/if}</td>
            {#if manyLANs}<td>{lanName(d.lan)}</td>{/if}
            <td class="nowrap use">{#if d.rx_bps > 0 || d.tx_bps > 0}↓ {bps(d.rx_bps)}<br /><span class="muted">↑ {bps(d.tx_bps)}</span>{:else}<span class="muted">—</span>{/if}</td>
            <td class="nowrap use" title={`Last 30 days: ↓ ${bytes(d.month.rx)} · ↑ ${bytes(d.month.tx)}`}>↓ {bytes(d.today.rx)}<br /><span class="muted">↑ {bytes(d.today.tx)}</span></td>
            <td class="actions">
              {#if !readOnly()}
                <button class="btn sm" class:q-btn={!isQuarantined(d)} title={isQuarantined(d) ? 'Restore network access' : 'Quarantine device'} onclick={() => toggleQuarantine(d)}>{isQuarantined(d) ? 'Restore' : 'Quarantine'}</button>
                <button class="btn sm" title="Edit device" onclick={() => open(d)}><Icon name="edit" size={14} />Edit</button>
                {#if d.static}<button class="btn ghost icon" title="Release fixed IP" onclick={() => unpin(d)}><Icon name="x" size={15} /></button>{/if}
              {/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan={manyLANs ? 7 : 6} class="empty">{loaded ? 'No devices match.' : 'Loading…'}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if edit}
  {@const ipErr = errs.find(e => e.path.endsWith('.ip'))?.message ?? ''}
  {@const nmErr = errs.find(e => e.path.endsWith('.name'))?.message ?? ''}
  <Modal title="Edit device" onclose={() => (edit = null)}>
    <div class="stack">
      <div class="field"><label for="dn">Hostname</label><input id="dn" class="input" bind:value={edit.name} placeholder="living-room-tv" class:invalid={nmErr} />
        <span class="err">{nmErr}</span>
        <span class="hint">Reachable as <span class="mono">{cleanHost(edit.name) || 'name'}.{app.rs!.candidate.system.domain}</span></span></div>
      <div class="field"><label for="di">Fixed IPv4 address</label><input id="di" class="input mono" bind:value={edit.ip} placeholder="192.168.1.50" class:invalid={ipErr} />
        <span class="err">{ipErr}</span>
        <span class="hint">Assigns a static DHCP lease for port forwards and firewall rules.</span></div>
      <div class="usage"><span class="muted">Internet usage</span><span>Today ↓ {bytes(edit.d.today.rx)} · ↑ {bytes(edit.d.today.tx)}</span><span>30 days ↓ {bytes(edit.d.month.rx)} · ↑ {bytes(edit.d.month.tx)}</span></div>
      <div class="muted mono">{edit.d.mac}</div>
      <div class="row gap">
        <button type="button" class="btn sm" class:q-btn={!isQuarantined(edit.d)} onclick={async () => { await toggleQuarantine(edit!.d); edit = null }}>{isQuarantined(edit.d) ? 'Restore access' : 'Quarantine device'}</button>
        {#if edit.d.static}<button type="button" class="btn ghost sm rel" onclick={async () => { if (await unpin(edit!.d)) edit = null }}><Icon name="x" size={14} />Release fixed IP</button>{/if}
      </div>
    </div>
    {#snippet footer()}<button class="btn" onclick={() => (edit = null)}>Cancel</button><button class="btn primary" onclick={save}>Save</button>{/snippet}
  </Modal>
{/if}

<style>
  .usage { display: flex; flex-direction: column; gap: 2px; font-size: 13px; padding: 10px 12px; background: var(--card-2); border-radius: 8px; }
  .use { font-size: 12.5px; line-height: 1.45; }
  .mu { display: flex; flex-direction: column; align-items: flex-end; font-size: 12px; text-align: right; white-space: nowrap; flex: none; }
  .mu .live { color: var(--accent-text); font-weight: 600; }
  .search { position: relative; }
  .search :global(svg) { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--dim); pointer-events: none; }
  .search .input { padding-left: 34px; width: 260px; }
  .dev { display: flex; align-items: center; gap: 12px; }
  .dic { width: 36px; height: 36px; border-radius: 10px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); flex: none; }
  .gone .dic { background: var(--card-2); color: var(--dim); }
  .gone td { color: var(--muted); }
  .dn { font-weight: 600; }
  .ds { font-size: 12px; color: var(--muted); display: flex; align-items: center; gap: 6px; white-space: nowrap; }
  .ds .fx { margin-left: 4px; }
  .ds .dot { width: 6px; height: 6px; box-shadow: none; }
  :is(.ds, .ms) .dot.active { background: var(--green); }
  :is(.ds, .ms) .dot.idle { background: transparent; box-shadow: inset 0 0 0 1.5px var(--green); }
  :is(.ds, .ms) .dot.offline { background: var(--dim); }
  .addr { line-height: 1.45; }
  .vend { font-family: var(--font, sans-serif); font-size: 12px; }
  .v6 { display: inline-block; max-width: 17ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: bottom; font-size: 12px; }
  .cp { background: none; border: 0; color: inherit; font: inherit; cursor: copy; padding: 0; }
  .mlist { display: none; }
  .mrow { display: flex; align-items: center; gap: 12px; width: 100%; padding: 11px 14px; background: none; border: 0; border-bottom: 1px solid var(--row-line); color: inherit; text-align: left; cursor: pointer; }
  .mrow:disabled { cursor: default; }
  .mrow:last-child { border-bottom: 0; }
  .mrow:not(:disabled):active { background: var(--card-2); }
  .mrow > :global(svg:last-child) { color: var(--dim); flex: none; }
  .mtxt { flex: 1; display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .mtxt .dn { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ms { display: flex; align-items: center; gap: 7px; font-size: 12px; color: var(--muted); min-width: 0; overflow: hidden; }
  .ms .dot { width: 6px; height: 6px; box-shadow: none; flex: none; }
  .ms .mono { font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .fx { display: inline-flex; align-items: center; gap: 3px; color: var(--accent-text); flex: none; }
  .mrow.gone .dic { background: var(--card-2); color: var(--dim); }
  .mrow.gone .dn { color: var(--muted); }
  .rel { align-self: flex-start; }
  .q-btn { color: var(--red-text); }
  .q-btn:hover:not(:disabled) { background: var(--red-soft); border-color: var(--red); color: var(--red-text); }
  .gap { gap: 10px; flex-wrap: wrap; }
  .page-head .actions { flex-wrap: wrap; }
  @media (max-width: 900px) { .search { flex: 1 1 200px; } .search .input { width: 100%; } .actions { width: 100%; } .mac { display: none; } }
  @media (max-width: 640px), (max-height: 520px) and (max-width: 1000px) {
    .desk { display: none; }
    .mlist { display: block; }
    .actions { gap: 8px; }
    .search { flex: 1 1 100%; }
    .search .input { height: 36px; }
  }
  @media (max-height: 520px) and (min-width: 641px) and (max-width: 1000px) {
    .mlist { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
    .mrow:nth-child(odd) { border-right: 1px solid var(--row-line); }
    .mrow:nth-last-child(2):nth-child(odd) { border-bottom: 0; }
  }
</style>
