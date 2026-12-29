<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { bps, bytes } from '../lib/format'
  import { app, ask, readOnly, saveCandidate, toast } from '../lib/store.svelte'
  import { get, post } from '../lib/api'
  import type { Device, FieldError, UsageHistory } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import Modal from '../components/Modal.svelte'
  import UsageBars from '../components/UsageBars.svelte'
  import { kind, byAddress, deviceName, stateName, deviceCategories } from '../lib/devices'

  import DeviceSnapshot from '../components/DeviceSnapshot.svelte'
  let selected = $state<Device | null>(null)
  let devices = $state<Device[]>([])
  let loaded = $state(false)
  let q = $state('')
  // The top-bar search hands a device over here, also while this page is
  // already open (the route does not change then, so the page stays).
  $effect(() => { if (app.deviceQuery) { q = app.deviceQuery; app.deviceQuery = '' } })
  let filter = $state<'all' | 'online' | 'offline'>('all')
  let order = $state<'address' | 'usage'>('address')
  // The period the usage column shows and sorts by; with the list in
  // address order it is today's.
  let period = $state<'today' | 'week' | 'month'>('today')
  const shownPeriod = $derived(order === 'usage' ? period : 'today')
  const periodWords = { today: 'today', week: 'in 7 days', month: 'in 30 days' } as const
  const used = (d: Device) => (d[shownPeriod]?.rx ?? 0) + (d[shownPeriod]?.tx ?? 0)
  let hist = $state<UsageHistory | null>(null)
  let histErr = $state(false)
  let histSpan = $state<'hours' | 'days'>('hours')
  let edit = $state<{
    d: Device
    customName: string
    category: string
    notes: string
    name: string
    ip: string
    origName: string
    origIP: string
    pin: boolean
    origPin: boolean
  } | null>(null)
  let errs = $state<FieldError[]>([])

  async function load() {
    try { devices = await get<Device[]>('/v1/devices'); loaded = true } catch { /* keep */ }
  }
  $effect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t) })

  // With a single network the column would say the same on every row.
  const manyLANs = $derived(app.rs!.candidate.lans.length > 1)
  const lanName = (id: string) => app.rs!.candidate.lans.find(l => l.id === id)?.name ?? id

  const shown = $derived(
    devices
      .filter(d => filter === 'all' || (filter === 'online') === d.online)
      .filter(d => !q || [d.custom_name, d.hostname, d.notes, d.category, d.vendor, d.ip, d.mac, ...(d.ipv6 ?? [])].some(v => v?.toLowerCase().includes(q.toLowerCase())))
      .sort((a, b) => order === 'usage' ? used(b) - used(a) || byAddress(a, b) : byAddress(a, b))
  )
  const onlineCount = $derived(devices.filter(d => d.online).length)
  // Pausing internet takes effect at once: no Apply.
  async function pause(d: Device, opt: { minutes?: number; until?: string }) {
    try {
      const r = await post<{ paused_until: number }>('/v1/devices/pause', { mac: d.mac, ...opt })
      d.paused = true; d.paused_until = r.paused_until || undefined
      if (edit?.d.mac === d.mac && edit.d.lan === d.lan && edit.d.ip === d.ip) edit.d = { ...d }
      toast('ok', `Internet paused for ${deviceName(d)}`)
      load()
    } catch (e: any) { toast('err', e?.message ?? 'Could not pause the device.') }
  }
  async function resume(d: Device) {
    try {
      await post('/v1/devices/resume', { mac: d.mac })
      d.paused = false; d.paused_until = undefined
      if (edit?.d.mac === d.mac && edit.d.lan === d.lan && edit.d.ip === d.ip) edit.d = { ...d }
      toast('ok', `Internet resumed for ${deviceName(d)}`)
      load()
    } catch (e: any) { toast('err', e?.message ?? 'Could not resume the device.') }
  }
  // "9:30 PM" today, "Mon 7:00 AM" another day; "" until resumed.
  // Wake-on-LAN: GateNova sends the packet on the device's network.
  async function wake(d: Device) {
    try {
      await post('/v1/devices/wake', { mac: d.mac, lan: d.lan })
      toast('ok', `Wake-up sent to ${deviceName(d)}`)
    } catch (e: any) { toast('err', e?.message ?? 'Could not send the wake-up.') }
  }
  function pausedUntil(d: Device) {
    if (!d.paused_until) return ''
    const t = new Date(d.paused_until * 1000), today = t.toDateString() === new Date().toDateString()
    return t.toLocaleString([], today ? { hour: 'numeric', minute: '2-digit' } : { weekday: 'short', hour: 'numeric', minute: '2-digit' })
  }
  // Seen for the first time in the last day.
  const isNew = (d: Device) => !!d.first_seen && Date.now() / 1000 - d.first_seen < 86400
  const pauseOptions: [string, { minutes?: number; until?: string }][] = [['30 min', { minutes: 30 }], ['1 hour', { minutes: 60 }], ['Until morning', { until: 'morning' }], ['Until resumed', {}]]
  const quarantinedSet = $derived(new Set((app.rs?.candidate.firewall.quarantined ?? []).map(m => m.toLowerCase())))
  const isQuarantined = (d: Device) => quarantinedSet.has(d.mac.toLowerCase())

  async function toggleQuarantine(d: Device) {
    if (readOnly()) return
    const mac = d.mac.toLowerCase()
    const currently = isQuarantined(d)
    const label = deviceName(d)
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
  // What each state means, shown on hover.
  const stateHelp: Record<Device['state'], string> = {
    active: 'Responded to GateNova or moved traffic in the last few minutes',
    idle: 'Connected but quiet (seen in the last 30 minutes)',
    offline: 'Not seen in the last 30 minutes',
  }
  /** The address to show first: IPv4, or the IPv6 of an IPv6-only device. */
  const addr = (d: Device) => d.ip || d.ipv6?.[0] || ''
  const cleanHost = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '')

  function open(d: Device) {
    if (readOnly()) return
    errs = []
    const mac = d.mac.toLowerCase()
    const meta = (app.rs?.candidate.devices ?? []).find(m => m.mac.toLowerCase() === mac)
    const lan = app.rs!.candidate.lans.find(l => l.id === d.lan)
    const sl = lan?.dhcp.static_leases.find(s => s.mac.toLowerCase() === mac)
    const hostVal = sl?.name ?? d.hostname ?? ''
    const ipVal = sl?.ip ?? d.ip ?? ''
    edit = {
      d,
      customName: meta?.name ?? d.custom_name ?? '',
      category: meta?.category ?? d.category ?? '',
      notes: meta?.notes ?? d.notes ?? '',
      name: hostVal,
      ip: ipVal,
      origName: hostVal,
      origIP: ipVal,
      pin: !!sl,
      origPin: !!sl,
    }
    loadHistory(d)
  }
  async function loadHistory(d: Device) {
    hist = null; histErr = false
    const q = new URLSearchParams({ mac: d.mac })
    if (d.ip) q.set('ip', d.ip)
    try {
      const h = await get<UsageHistory>('/v1/devices/usage?' + q)
      if (edit?.d.mac === d.mac && edit.d.lan === d.lan && edit.d.ip === d.ip) hist = h // still the open device
    } catch { if (edit?.d.mac === d.mac && edit.d.lan === d.lan && edit.d.ip === d.ip) histErr = true }
  }
  async function save() {
    if (!edit) return
    const { d, customName, category, notes, name, ip, origName, origIP, pin, origPin } = edit
    const mac = d.mac.toLowerCase()
    const candLan = app.rs!.candidate.lans.find(l => l.id === d.lan)
    const relayed = !!(candLan?.dhcp.enabled && candLan.dhcp.mode === 'relay')
    const clean = cleanHost(name)
    const leaseFieldsChanged = clean !== cleanHost(origName) || ip.trim() !== origIP.trim()
    const wantPin = pin || (!origPin && leaseFieldsChanged)
    const dhcpChanged = !relayed && ((wantPin !== origPin) || (wantPin && leaseFieldsChanged))
    errs = await saveCandidate(c => {
      const list = (c.devices ?? []).filter(m => m.mac.toLowerCase() !== mac)
      const dn = customName.trim(), cat = category.trim(), nt = notes.trim()
      if (dn || cat || nt) {
        list.push({ mac, ...(dn ? { name: dn } : {}), ...(cat ? { category: cat } : {}), ...(nt ? { notes: nt } : {}) })
      }
      c.devices = list.length ? list : undefined

      if (dhcpChanged) {
        const lan = c.lans.find(l => l.id === d.lan)
        if (lan) {
          const leases = lan.dhcp.static_leases
          const j = leases.findIndex(s => s.mac.toLowerCase() === mac)
          if (!wantPin) {
            if (j >= 0) leases.splice(j, 1)
          } else {
            const entry = { mac: d.mac, ip: ip.trim(), name: clean }
            if (j >= 0) leases[j] = entry; else leases.push(entry)
          }
        }
      }
    }, dhcpChanged ? 'Saved. Apply to update the device.' : 'Device details saved. Apply to keep them (DNS will not reload).')
    if (!errs.length) edit = null
  }
  async function unpin(d: Device): Promise<boolean> {
    if (readOnly()) return false
    if (!(await ask('Release fixed IP', `Remove the fixed IP reservation for ${deviceName(d)}?`, 'Release'))) return false
    const mac = d.mac.toLowerCase()
    const fe = await saveCandidate(c => {
      const lan = c.lans.find(l => l.id === d.lan)
      if (lan) lan.dhcp.static_leases = lan.dhcp.static_leases.filter(s => s.mac.toLowerCase() !== mac)
    })
    return fe.length === 0
  }
  function copy(t: string) { navigator.clipboard?.writeText(t).then(() => toast('ok', 'Copied ' + t)).catch(() => {}) }
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Devices</h1><p>{onlineCount} online · {devices.length} known</p></div>
    <div class="actions">
      <div class="search"><Icon name="search" size={16} /><input class="input" placeholder="Search devices" bind:value={q} /></div>
      <div class="seg" role="group" aria-label="Order">{#each [['address', 'By address'], ['usage', 'By usage']] as [o, l]}<button class:on={order === o} onclick={() => (order = o as typeof order)}>{l}</button>{/each}</div>
      {#if order === 'usage'}<div class="seg" role="group" aria-label="Usage period">{#each [['today', 'Today'], ['week', '7 days'], ['month', '30 days']] as [p, l]}<button class:on={period === p} onclick={() => (period = p as typeof period)}>{l}</button>{/each}</div>{/if}
      <div class="seg" role="group" aria-label="Status filter">{#each ['all', 'online', 'offline'] as f}<button type="button" class:on={filter === f} onclick={() => (filter = f as typeof filter)}>{f[0].toUpperCase() + f.slice(1)}</button>{/each}</div>
    </div>
  </div>

  <div class="card mlist">
    {#each shown as d (d.lan + "/" + d.mac + "/" + d.ip)}
      <button class="mrow" class:gone={!d.online} onclick={() => selected = d}>
        <span class="dic"><SectionIcon name={kind(d)} size={19} /></span>
        <span class="mtxt">
          <span class="dn">{deviceName(d)}{#if isQuarantined(d)} <span class="badge red">Quarantined</span>{:else if d.paused} <span class="badge amber">Paused</span>{:else if isNew(d)} <span class="badge blue">New</span>{/if}</span>
          <span class="ms"><span class="dot {d.state}" title={stateHelp[d.state]}></span><span class="mono">{addr(d)}</span>{#if d.static}<span class="fx" title="Fixed address" aria-label="Fixed address"><Icon name="pin" size={11} /></span>{/if}{#if d.hostname && d.vendor}<span class="vd">· {d.vendor}</span>{/if}</span>
        </span>
        <span class="mu">{#if d.rx_bps > 0}<span class="live">↓ {bps(d.rx_bps)}</span>{/if}<span class="muted">{bytes(used(d))}{order === 'address' ? ' today' : ''}</span></span>
        <Icon name="chevron" size={16} />
      </button>
    {:else}
      <div class="empty">{loaded ? 'No devices match.' : 'Loading…'}</div>
    {/each}
  </div>

  <div class="card table-wrap desk">
    <table class="t">
      <thead><tr><th>Device</th><th>IP address</th><th class="mac">MAC address</th>{#if manyLANs}<th>Network</th>{/if}<th>Speed</th><th>Used {periodWords[shownPeriod]}</th><th></th></tr></thead>
      <tbody>
        {#each shown as d (d.lan + "/" + d.mac + "/" + d.ip)}
          <tr class:gone={!d.online}>
            <td>
              <div class="dev">
                <span class="dic"><SectionIcon name={kind(d)} size={19} /></span>
                <div>
                  <div class="dn"><button class="device-link" onclick={() => selected = d}>{deviceName(d)}</button>{#if isQuarantined(d)} <span class="badge red">Quarantined</span>{:else if d.paused} <span class="badge amber" title={d.paused_until ? `Until ${pausedUntil(d)}` : 'Until resumed'}>Paused</span>{:else if isNew(d)} <span class="badge blue" title={`First seen ${new Date(d.first_seen! * 1000).toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' })}`}>New</span>{/if}</div>
                  <div class="ds"><span class="dot {d.state}" title={stateHelp[d.state]}></span><span title={stateHelp[d.state]}>{stateName(d)}</span>{#if d.static}<span class="fx" title="Always gets this address"><Icon name="pin" size={11} />Fixed</span>{/if}</div>
                </div>
              </div>
            </td>
            <td class="mono addr">{addr(d)}{#each d.ip ? d.ipv6 ?? [] : (d.ipv6 ?? []).slice(1) as a}<br /><span class="muted v6" title={a}>{a}</span>{/each}</td>
            <td class="mono mac"><button class="cp" title="Copy" onclick={() => copy(d.mac)}>{d.mac}</button>{#if d.vendor}<br /><span class="muted vend">{d.vendor}</span>{/if}</td>
            {#if manyLANs}<td>{lanName(d.lan)}</td>{/if}
            <td class="nowrap use">{#if d.rx_bps > 0 || d.tx_bps > 0}↓ {bps(d.rx_bps)}<br /><span class="muted">↑ {bps(d.tx_bps)}</span>{:else}<span class="muted">—</span>{/if}</td>
            <td class="nowrap use">↓ {bytes(d[shownPeriod].rx)}<br /><span class="muted">↑ {bytes(d[shownPeriod].tx)}</span></td>
            <td class="actions">
              {#if !readOnly()}
                {#if d.paused}<button class="btn sm" title={d.paused_until ? `Paused until ${pausedUntil(d)}` : 'Paused until resumed'} onclick={() => resume(d)}>Resume</button>{/if}
                {#if !d.online}<button class="btn sm" title="Send a Wake-on-LAN packet" onclick={() => wake(d)}><Icon name="power" size={14} />Wake</button>{/if}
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

{#if selected}
  {@const d = selected}
  <DeviceSnapshot device={d} onclose={() => selected = null} action="Manage device"
    onmanage={readOnly() ? undefined : () => { open(d); selected = null }} />
{/if}

{#if edit}
  {@const ipErr = errs.find(e => e.path.includes('static_leases') && e.path.endsWith('.ip'))?.message ?? ''}
  {@const nmErr = errs.find(e => e.path.includes('static_leases') && e.path.endsWith('.name'))?.message ?? ''}
  {@const dnErr = errs.find(e => e.path.startsWith('devices[') && e.path.endsWith('.name'))?.message ?? ''}
  {@const catErr = errs.find(e => e.path.startsWith('devices[') && e.path.endsWith('.category'))?.message ?? ''}
  {@const ntErr = errs.find(e => e.path.startsWith('devices[') && e.path.endsWith('.notes'))?.message ?? ''}
  {@const devErr = errs.find(e => e.path === 'devices' || (e.path.startsWith('devices[') && e.path.endsWith('.mac')))?.message ?? ''}
  {@const relayed = app.rs!.candidate.lans.find(l => l.id === edit!.d.lan && l.dhcp.enabled && l.dhcp.mode === 'relay')}
  <Modal title="Edit device" onclose={() => (edit = null)}>
    <div class="stack">
      {#if devErr}<span class="err">{devErr}</span>{/if}
      <div class="grid2">
        <div class="field"><label for="dcn">Display name</label><input id="dcn" class="input" bind:value={edit.customName} placeholder={edit.d.hostname || 'Living Room TV'} maxlength="64" class:invalid={dnErr} />
          <span class="err">{dnErr}</span>
          <span class="hint">Shown in GateNova only; does not change DNS records.</span></div>
        <div class="field"><label for="dcat">Category</label>
          <select id="dcat" class="input" bind:value={edit.category} class:invalid={catErr}>
            {#each deviceCategories as cat}<option value={cat.value}>{cat.label}</option>{/each}
          </select>
          <span class="err">{catErr}</span>
        </div>
      </div>
      <div class="field"><label for="dnt">Notes</label><input id="dnt" class="input" bind:value={edit.notes} placeholder="Optional location or owner note" maxlength="256" class:invalid={ntErr} />
        <span class="err">{ntErr}</span>
      </div>
      {#if relayed}
        <p class="muted rl">Hostnames and fixed addresses on {relayed.name} come from its DHCP server, <span class="mono">{(relayed.dhcp.relay ?? []).join(', ')}</span>.</p>
      {:else}
      <label class="row pin-row"><input type="checkbox" bind:checked={edit.pin} /><span>Reserve fixed IPv4 address via DHCP</span></label>
      <div class="field"><label for="dn">Hostname</label><input id="dn" class="input" bind:value={edit.name} oninput={() => { if (edit) edit.pin = true }} placeholder="living-room-tv" class:invalid={nmErr} />
        <span class="err">{nmErr}</span>
        <span class="hint">Reachable as <span class="mono">{cleanHost(edit.name) || 'name'}.{app.rs!.candidate.system.domain}</span> when reserved</span></div>
      <div class="field"><label for="di">Fixed IPv4 address</label><input id="di" class="input mono" bind:value={edit.ip} oninput={() => { if (edit) edit.pin = true }} placeholder="192.168.1.50" class:invalid={ipErr} />
        <span class="err">{ipErr}</span>
        <span class="hint">Assigns a static DHCP lease for port forwards and firewall rules.</span></div>
      {/if}
      <div class="usage">
        <div class="uh"><span class="muted">Internet usage</span>
          <div class="seg sm" role="group" aria-label="History">{#each [['hours', '24 hours'], ['days', '30 days']] as [k, l]}<button type="button" class:on={histSpan === k} onclick={() => (histSpan = k as typeof histSpan)}>{l}</button>{/each}</div>
        </div>
        {#if hist}<UsageBars points={histSpan === 'hours' ? hist.hours : hist.days} mode={histSpan} />
        {:else}<div class="hph muted">{histErr ? 'Usage history is not available right now.' : 'Loading…'}</div>{/if}
        <div class="tot">{#each [['Today', edit.d.today], ['7 days', edit.d.week], ['30 days', edit.d.month]] as [l, u]}{@const c = u as Device['today']}<div><span class="muted">{l}</span><span>↓ {bytes(c.rx)}</span><span>↑ {bytes(c.tx)}</span></div>{/each}</div>
      </div>
      <div class="pause">
        {#if edit.d.paused}
          <span class="pz"><Icon name="clock" size={15} />Internet paused {edit.d.paused_until ? `until ${pausedUntil(edit.d)}` : 'until resumed'}</span>
          <button type="button" class="btn sm" onclick={() => resume(edit!.d)}>Resume</button>
        {:else}
          <span class="muted">Pause internet</span>
          <div class="popts">{#each pauseOptions as [l, o]}<button type="button" class="btn sm" onclick={() => pause(edit!.d, o)}>{l}</button>{/each}</div>
        {/if}
      </div>
      <div class="wake">
        <span class="muted">Wake-on-LAN</span>
        <button type="button" class="btn sm" onclick={() => wake(edit!.d)}><Icon name="power" size={14} />Wake</button>
        <span class="muted small">Works when Wake-on-LAN is on in the device.</span>
      </div>
      <div class="muted mono">{edit.d.mac}</div>
      <div class="row gap">
        <button type="button" class="btn sm" class:q-btn={!isQuarantined(edit.d)} onclick={async () => { await toggleQuarantine(edit!.d); edit = null }}>{isQuarantined(edit.d) ? 'Restore access' : 'Quarantine device'}</button>
        {#if (edit.pin || edit.d.static) && !relayed}<button type="button" class="btn ghost sm rel" onclick={async () => { if (await unpin(edit!.d)) edit = null }}><Icon name="x" size={14} />Release fixed IP</button>{/if}
      </div>
    </div>
    {#snippet footer()}<button class="btn" onclick={() => (edit = null)}>Cancel</button><button class="btn primary" onclick={save}>Save</button>{/snippet}
  </Modal>
{/if}

<style>
  .device-link {color:inherit; font:inherit; text-align:left; background:none; padding:0; border:0; cursor:pointer; overflow-wrap:anywhere}
  .device-link:hover {color:var(--accent-text); text-decoration:underline}
  .rl { margin: 0; font-size: 13px; }
  .usage { display: flex; flex-direction: column; gap: 8px; font-size: 13px; padding: 10px 12px; background: var(--card-2); border-radius: 8px; }
  .uh { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .seg.sm { align-self: center; padding: 2px; }
  .seg.sm button { padding: 3px 10px; font-size: 12px; }
  .hph { height: 150px; display: grid; place-items: center; font-size: 12.5px; }
  .tot { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; font-size: 12.5px; }
  .tot div { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
  .tot span { white-space: nowrap; }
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
  .ms > span:not(.mono) { white-space: nowrap; }
  /* Short of room, the vendor gives way before the address does. */
  .ms .mono { flex-shrink: 0; max-width: 100%; }
  .ms .vd { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .fx { display: inline-flex; align-items: center; gap: 3px; color: var(--accent-text); flex: none; }
  .mrow.gone .dic { background: var(--card-2); color: var(--dim); }
  .mrow.gone .dn { color: var(--muted); }
  .rel { align-self: flex-start; }
  .pause { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; font-size: 13px; }
  .pause .pz { display: inline-flex; align-items: center; gap: 6px; color: var(--amber-text); font-weight: 500; }
  .pause .pz + .btn { margin-left: auto; }
  .wake { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; font-size: 13px; }
  .popts { display: flex; flex-wrap: wrap; gap: 6px; }
  .q-btn { color: var(--red-text); }
  .q-btn:hover:not(:disabled) { background: var(--red-soft); border-color: var(--red); color: var(--red-text); }
  .gap { gap: 10px; flex-wrap: wrap; }
  .page-head .actions { flex-wrap: wrap; }
  @media (max-width: 380px) {
    .mrow { gap: 9px; padding: 11px 10px; }
    .dic { width: 32px; height: 32px; }
    .ms .vd, .ms .fx { display: none; }
  }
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
