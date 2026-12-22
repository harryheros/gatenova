<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { get, post } from '../lib/api'
  import { app, readOnly, saveCandidate, clone, fieldErr, uid, ask, toast } from '../lib/store.svelte'
  import { protoLabel, compact, bytes } from '../lib/format'
  import type { Rule, FieldError, FirewallStats, RuleCounter, RuleMatchResult } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import Modal from '../components/Modal.svelte'
  import Tabs from '../components/Tabs.svelte'
  import Toggle from '../components/Toggle.svelte'
  import Endpoint from '../components/Endpoint.svelte'
  import { weekDays, scheduleLabel } from '../lib/schedule'

  const c = $derived(app.rs!.candidate)
  const ifaces = $derived([
    ...c.lans.map(l => ({ id: l.id, label: l.name, kind: 'lan' as const })),
    ...(c.wireguard.enabled ? [{ id: 'wg', label: 'WireGuard', kind: 'lan' as const }] : []),
    ...c.wans.filter(w => w.enabled).map(w => ({ id: w.id, label: w.name, kind: 'wan' as const })),
  ])
  let tab = $state(app.rs!.candidate.lans[0]?.id ?? 'lan')
  $effect(() => { if (!ifaces.some(i => i.id === tab) && ifaces.length) tab = ifaces[0].id })
  const tabs = $derived(ifaces.map(i => ({ id: i.id, label: i.label, count: c.firewall.rules.filter(r => r.interface === i.id).length })))
  const cur = $derived(ifaces.find(i => i.id === tab))
  const rules = $derived(c.firewall.rules.map((r, gi) => ({ r, gi })).filter(x => x.r.interface === tab))
  const forwards = $derived(cur?.kind === 'wan' ? c.port_forwards.filter(p => p.enabled && (p.wan === 'any' || p.wan === tab)) : [])
  const mgmtHere = $derived(c.lans[0]?.id === tab || c.management.allow_lans.includes(tab))
  const lanHere = $derived(c.lans.find(l => l.id === tab) ?? (tab === 'wg' ? { role: c.wireguard.role } : undefined))
  const guestNets = $derived(c.lans.filter(l => l.role === 'guest'))

  let stats = $state<FirewallStats | null>(null)
  let resetting = $state(false)
  async function loadStats() {
    try { stats = await get<FirewallStats>('/v1/firewall/stats') } catch { /* ignore */ }
  }
  $effect(() => {
    loadStats()
    const t = setInterval(() => { if (!document.hidden) loadStats() }, 5000)
    return () => clearInterval(t)
  })
  async function resetCounters() {
    if (!(await ask('Reset firewall counters', 'Zero all firewall packet and byte hit counters? Active connections are not interrupted. This action is recorded in the audit log.', 'Reset counters', false))) return
    resetting = true
    try {
      await post('/v1/firewall/stats/reset')
      await loadStats()
      toast('ok', 'Firewall rule counters reset.')
    } catch (e: any) {
      toast('err', e?.message ?? 'Could not reset counters.')
    } finally {
      resetting = false
    }
  }
  const totalBlockedPkts = $derived(stats ? stats.default_drop.packets + stats.wan_guard.packets : (app.status?.firewall.blocked ?? 0))
  const totalBlockedBytes = $derived(stats ? stats.default_drop.bytes + stats.wan_guard.bytes : 0)
  const enabledRules = $derived(c.firewall.rules.filter(r => r.enabled).length)
  const enabledForwards = $derived(c.port_forwards.filter(p => p.enabled).length)
  const zonePosture = $derived.by(() => {
    if (cur?.kind === 'wan') {
      const wanCfg = c.wans.find(w => w.id === tab)
      return `Inbound traffic blocked unless a rule or port forward allows it${wanCfg?.allow_private ? '' : ' · Private sources blocked'}`
    }
    if (lanHere?.role === 'trusted') return `Trusted network · All traffic allowed${guestNets.length ? ' except to guest networks' : ''}${mgmtHere ? ' · Anti-lockout' : ''}`
    if (lanHere?.role === 'guest') return 'Guest network · Internet only'
    if (lanHere?.role === 'iot') return 'IoT network · Internet only'
    return 'Custom network · Only what the rules below allow'
  })
  function fmtHits(rc?: RuleCounter) {
    if (!rc || rc.packets === 0) return null
    return { pkts: compact(rc.packets), vol: bytes(rc.bytes) }
  }
  const sysHits = (key: string) => fmtHits(stats?.system?.[key])
  const ddHits = $derived(sysHits('default-drop:' + tab))
  const antiLockoutHits = $derived(sysHits('anti-lockout'))
  const essentialHits = $derived(sysHits('essential'))
  const wanGuardCoreHits = $derived(sysHits('wan-guard-core') ?? fmtHits(stats?.wan_guard))
  const wanPrivateHits = $derived(sysHits('wan-private:' + tab))
  const guestIsoHits = $derived(sysHits('guest-iso:' + tab))
  const policyHits = $derived(sysHits('policy:' + tab))

  let edit = $state<{ r: Rule; gi: number } | null>(null)
  let errs = $state<FieldError[]>([])
  let testOpen = $state(false)
  let testForm = $state({ interface: 'lan', protocol: 'tcp', source: '192.168.1.100', destination: '1.1.1.1', dest_port: '443' })
  let testRes = $state<RuleMatchResult | null>(null)
  let testErr = $state('')
  let testBusy = $state(false)

  function openTest() {
    testRes = null
    testErr = ''
    const isWan = cur?.kind === 'wan'
    testForm = {
      interface: tab,
      protocol: 'tcp',
      source: isWan ? '198.51.100.7' : '192.168.1.100',
      destination: isWan ? '203.0.113.10' : '1.1.1.1',
      dest_port: '443',
    }
    testOpen = true
  }
  async function runTest(e: Event) {
    e.preventDefault()
    testBusy = true; testErr = ''; testRes = null
    try {
      testRes = await post<RuleMatchResult>('/v1/firewall/test', {
        interface: testForm.interface,
        protocol: testForm.protocol,
        source: testForm.source.trim(),
        destination: testForm.destination.trim(),
        dest_port: testForm.protocol === 'icmp' ? 0 : Number(testForm.dest_port) || 0,
      })
    } catch (err) {
      testErr = (err as Error).message
    } finally {
      testBusy = false
    }
  }

  function epLabel(v: string) {
    if (v === 'any') return 'Any'
    if (v === 'self') return 'GateNova'
    if (v === 'wg-net') return 'WireGuard network'
    if (v.endsWith('-net')) return (c.lans.find(l => l.id + '-net' === v)?.name ?? v) + ' network'
    if (v.startsWith('alias:')) return v.slice(6)
    return v
  }
  function insertIndex(iface: string) {
    let at = -1
    c.firewall.rules.forEach((x, i) => { if (x.interface === iface) at = i })
    return at + 1
  }
  function open(r: Rule | null, gi: number) {
    errs = []
    edit = { r: clone(r ?? { id: uid('r'), interface: tab, enabled: true, action: 'pass', family: 'any', protocol: 'any', source: cur?.kind === 'lan' ? tab + '-net' : 'any', destination: 'any', dest_port: '', log: false, description: '' }), gi }
  }
  async function save() {
    if (!edit) return
    const r = clone(edit.r), gi = edit.gi
    if (!['tcp', 'udp', 'tcp/udp'].includes(r.protocol)) r.dest_port = ''
    // Midnight as an end is the end of the day; every day needs no list.
    if (r.schedule?.end === '00:00') r.schedule.end = '24:00'
    if (r.schedule && (r.schedule.days?.length ?? 0) === 7) delete r.schedule.days
    errs = await saveCandidate(cf => {
      if (gi < 0) {
        // New rules go after the last rule of this interface.
        let at = -1
        cf.firewall.rules.forEach((x, i) => { if (x.interface === r.interface) at = i })
        cf.firewall.rules.splice(at + 1, 0, r)
      } else cf.firewall.rules[gi] = r
    })
    if (!errs.length) edit = null
  }
  async function move(gi: number, dir: -1 | 1) {
    const list = rules.map(x => x.gi)
    const pos = list.indexOf(gi), other = list[pos + dir]
    if (other === undefined) return
    await saveCandidate(cf => { const t = cf.firewall.rules[gi]; cf.firewall.rules[gi] = cf.firewall.rules[other]; cf.firewall.rules[other] = t }, '')
  }
  async function remove(gi: number) {
    if (!(await ask('Delete rule', 'Delete this firewall rule?', 'Delete'))) return
    await saveCandidate(cf => { cf.firewall.rules.splice(gi, 1) })
  }
  async function toggle(gi: number, v: boolean) { await saveCandidate(cf => { cf.firewall.rules[gi].enabled = v }, '') }
  const ep = (f: string) => edit ? fieldErr(errs, `firewall.rules[${edit.gi < 0 ? insertIndex(edit.r.interface) : edit.gi}].${f}`) : ''
  // Schedule: on and off, and the days, kept as the configuration has them.
  function setScheduled(on: boolean) {
    if (!edit) return
    if (on) edit.r.schedule = { start: '22:00', end: '07:00' }
    else delete edit.r.schedule
  }
  const dayOn = (d: string) => !edit?.r.schedule?.days?.length || edit.r.schedule.days.includes(d)
  function toggleDay(d: string) {
    const s = edit?.r.schedule
    if (!s) return
    const days = weekDays.map(([x]) => x).filter(x => (x === d ? !dayOn(x) : dayOn(x)))
    if (days.length) s.days = days // at least one day stays
  }
  const tz = $derived(app.rs!.running.system.timezone)
  const actionBadge = { pass: 'green', block: 'red', reject: 'amber' } as const
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Firewall Rules</h1><p>Rules apply to traffic entering an interface, top to bottom. The first match wins.</p></div>
    <div class="actions">
      <button class="btn" onclick={openTest}><Icon name="search" size={15} />Test match</button>
      {#if !readOnly()}
        <button class="btn" disabled={resetting} onclick={resetCounters}><Icon name="refresh" size={15} />{resetting ? 'Resetting…' : 'Reset counters'}</button>
        <button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add rule</button>
      {/if}
    </div>
  </div>

  <section class="card kpi-strip" aria-label="Firewall posture">
    <a class="kpi kpi-link" href="#/diagnostics">
      <span class="kk">Active Connections</span>
      <span class="kv">{compact(app.status?.system.conntrack ?? 0)}</span>
      <span class="ks">{app.status?.firewall.offload ?? c.system.flow_offload ? 'Flow offload on' : 'Flow offload off'}</span>
    </a>
    <div class="kpi">
      <span class="kk">Blocked Packets</span>
      <span class="kv">{compact(totalBlockedPkts)}</span>
      <span class="ks">{totalBlockedBytes ? `${bytes(totalBlockedBytes)} dropped` : 'Default deny & WAN guard'}</span>
    </div>
    <div class="kpi">
      <span class="kk">WAN Guard</span>
      <span class="kv">{compact(stats?.wan_guard.packets ?? 0)}</span>
      <span class="ks">Spoofed, bogon, IP options</span>
    </div>
    <div class="kpi">
      <span class="kk">Active Policy</span>
      <span class="kv">{enabledRules} {enabledRules === 1 ? 'rule' : 'rules'}</span>
      <span class="ks">{enabledForwards} port {enabledForwards === 1 ? 'forward' : 'forwards'} · {c.firewall.aliases.length} {c.firewall.aliases.length === 1 ? 'alias' : 'aliases'}</span>
    </div>
  </section>

  <Tabs {tabs} bind:active={tab} />
  <div class="posture"><SectionIcon name="firewall" size={15} /><span>{zonePosture}</span></div>

  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th style="width:84px"></th><th>Action</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Port</th><th>Hits</th><th>Description</th><th></th></tr></thead>
      <tbody>
        {#if cur?.kind === 'lan' && mgmtHere}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>TCP</td><td>Any</td><td>GateNova</td><td class="mono">80, {c.management.https_port}</td>
            <td class="hits">{#if antiLockoutHits}<span class="mono">{antiLockoutHits.pkts}</span><span class="hsub">{antiLockoutHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">Anti-lockout: web interface always reachable</td><td></td></tr>
        {/if}
        {#if cur?.kind === 'lan'}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>DNS, DHCP, ICMP</td><td>Any</td><td>GateNova</td><td class="mono">53, 67</td>
            <td class="hits">{#if essentialHits}<span class="mono">{essentialHits.pkts}</span><span class="hsub">{essentialHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">Essential services (DNS, DHCP, ICMP)</td><td></td></tr>
        {/if}
        {#if cur?.kind === 'wan'}
          {@const wanCfg = c.wans.find(w => w.id === tab)}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Local subnets, reserved ranges</td><td>Any</td><td>—</td>
            <td class="hits">{#if wanGuardCoreHits}<span class="mono">{wanGuardCoreHits.pkts}</span><span class="hsub">{wanGuardCoreHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">Bogon, spoofed, and IP-option packets</td><td></td></tr>
          {#if !wanCfg?.allow_private}
            <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Private networks</td><td>Any</td><td>—</td>
              <td class="hits">{#if wanPrivateHits}<span class="mono">{wanPrivateHits.pkts}</span><span class="hsub">{wanPrivateHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
              <td class="muted">Except this WAN's local subnet (<a href="#/interfaces/wan">change</a>)</td><td></td></tr>
          {/if}
        {/if}
        {#each forwards as f}
          {@const fh = fmtHits(stats?.forwards[f.id])}
          <tr class="sys"><td><Icon name="forward" size={15} /></td><td><span class="badge green">Pass</span></td><td>{protoLabel[f.protocol]}</td><td>{epLabel(f.source)}</td><td class="mono">{f.internal_ip}</td><td class="mono">{f.internal_port || f.external_port}</td>
            <td class="hits">{#if fh}<span class="mono">{fh.pkts}</span><span class="hsub">{fh.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">Port forward: <a href="#/firewall/forward">{f.name}</a></td><td></td></tr>
        {/each}
        {#each rules as { r, gi }, i}
          {@const rh = fmtHits(stats?.rules[r.id])}
          <tr class:off={!r.enabled}>
            <td class="ord">
              <div class="ord-in"><span class="idx">{i + 1}</span><Toggle checked={r.enabled} ariaLabel={`Enable rule ${r.description || r.id}`} disabled={readOnly()} onchange={(v) => toggle(gi, v)} /></div>
            </td>
            <td><span class="badge {actionBadge[r.action]}">{r.action === 'pass' ? 'Pass' : r.action === 'block' ? 'Block' : 'Reject'}</span>{#if r.log}<span class="logi" title="Logged"><Icon name="list" size={14} /></span>{/if}</td>
            <td>{protoLabel[r.protocol]}{r.family !== 'any' ? ` · ${r.family === 'ipv4' ? 'v4' : 'v6'}` : ''}</td>
            <td>{epLabel(r.source)}</td>
            <td>{epLabel(r.destination)}</td>
            <td class="mono">{r.dest_port ? (r.dest_port.startsWith('alias:') ? r.dest_port.slice(6) : r.dest_port) : '—'}</td>
            <td class="hits">{#if !r.enabled}<span class="muted">—</span>{:else if rh}<span class="mono">{rh.pkts}</span><span class="hsub">{rh.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td>{r.description || (r.schedule ? '' : '—')}{#if r.schedule}{@const on = stats?.schedules?.[r.id]}<div class="when" class:now={on}><Icon name="clock" size={13} /><span>{scheduleLabel(r.schedule, true)}</span>{#if on !== undefined && r.enabled}<span class="state">{on ? 'On now' : 'Off now'}</span>{/if}</div>{/if}</td>
            <td class="actions">
              {#if !readOnly()}
                <button class="btn ghost icon" title="Move up" disabled={i === 0} onclick={() => move(gi, -1)}><Icon name="chevronUp" size={16} /></button>
                <button class="btn ghost icon" title="Move down" disabled={i === rules.length - 1} onclick={() => move(gi, 1)}><Icon name="chevronDown" size={16} /></button>
                <button class="btn ghost icon" title="Edit" onclick={() => open(r, gi)}><Icon name="edit" size={16} /></button>
                <button class="btn ghost icon" title="Delete" onclick={() => remove(gi)}><Icon name="trash" size={16} /></button>
              {/if}
            </td>
          </tr>
        {/each}
        {#if lanHere?.role === 'trusted'}
          {#if guestNets.length}
            <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Any</td><td>{guestNets.map(g => g.name).join(', ')}</td><td>—</td>
              <td class="hits">{#if guestIsoHits}<span class="mono">{guestIsoHits.pkts}</span><span class="hsub">{guestIsoHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
              <td class="muted">Guest networks are isolated</td><td></td></tr>
          {/if}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>Any</td><td>Any</td><td>Any</td><td>—</td>
            <td class="hits">{#if policyHits}<span class="mono">{policyHits.pkts}</span><span class="hsub">{policyHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">Trusted network: all remaining traffic allowed (<a href={tab === 'wg' ? '#/vpn/wireguard' : '#/interfaces/lan'}>change</a>)</td><td></td></tr>
        {:else if lanHere?.role === 'guest' || lanHere?.role === 'iot'}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>Any</td><td>Any</td><td>Internet</td><td>—</td>
            <td class="hits">{#if policyHits}<span class="mono">{policyHits.pkts}</span><span class="hsub">{policyHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">{lanHere.role === 'guest' ? 'Guest' : 'IoT'} network: internet only (<a href="#/interfaces/lan">change</a>)</td><td></td></tr>
        {/if}
        <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Any</td><td>Any</td><td>—</td>
          <td class="hits">{#if ddHits}<span class="mono">{ddHits.pkts}</span><span class="hsub">{ddHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
          <td class="muted">Default deny: block all unmatched traffic</td><td></td></tr>
      </tbody>
    </table>
  </div>
  {#if cur?.kind === 'wan'}
    <p class="note muted"><Icon name="info" size={15} /> Return traffic for outbound connections is always allowed. Use Port Forward to expose a LAN service.</p>
  {/if}
</div>

{#if edit}
  <Modal title={edit.gi < 0 ? 'Add rule' : 'Edit rule'} onclose={() => (edit = null)} wide>
    <div class="stack">
      <div class="grid3">
        <div class="field"><span class="label">Action</span>
          <div class="seg" role="radiogroup" aria-label="Action">{#each ['pass', 'block', 'reject'] as a}<button type="button" role="radio" aria-checked={edit.r.action === a} class:on={edit.r.action === a} onclick={() => (edit!.r.action = a as Rule['action'])}>{a === 'pass' ? 'Pass' : a === 'block' ? 'Block' : 'Reject'}</button>{/each}</div>
          <span class="hint">Block drops silently. Reject notifies the sender.</span></div>
        <div class="field"><label for="if">Interface</label>
          <select id="if" class="input" bind:value={edit.r.interface}>{#each ifaces as i}<option value={i.id}>{i.label}</option>{/each}</select></div>
        <div class="field"><label for="fam">IP version</label>
          <select id="fam" class="input" bind:value={edit.r.family}><option value="any">IPv4 + IPv6</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select></div>
      </div>
      <div class="grid3">
        <div class="field"><label for="pr">Protocol</label>
          <select id="pr" class="input" bind:value={edit.r.protocol}>{#each Object.entries(protoLabel) as [k, v]}<option value={k}>{v}</option>{/each}</select></div>
        <div class="field"><label for="src">Source</label><Endpoint id="src" bind:value={edit.r.source} invalid={!!ep('source')} /><span class="err">{ep('source')}</span></div>
        <div class="field"><label for="dst">Destination</label><Endpoint id="dst" bind:value={edit.r.destination} self invalid={!!ep('destination')} /><span class="err">{ep('destination')}</span></div>
      </div>
      {#if ['tcp', 'udp', 'tcp/udp'].includes(edit.r.protocol)}
        <div class="grid3">
          <div class="field"><label for="dp">Destination port</label>
            <input id="dp" class="input mono" list="port-aliases" placeholder="Any, 443, 8000-8100" bind:value={edit.r.dest_port} class:invalid={ep('dest_port')} />
            <datalist id="port-aliases">{#each c.firewall.aliases.filter(a => a.type === 'ports') as a}<option value={'alias:' + a.name}>{a.description || a.name}</option>{/each}</datalist>
            <span class="err">{ep('dest_port')}</span></div>
        </div>
      {/if}
      <div class="field"><label for="ds">Description</label><input id="ds" class="input" bind:value={edit.r.description} placeholder="What this rule is for" /></div>
      <div class="sched">
        <Toggle checked={!!edit.r.schedule} label="Only at certain times" onchange={setScheduled} />
        {#if edit.r.schedule}
          {@const s = edit.r.schedule}
          <div class="days" role="group" aria-label="Days">
            {#each weekDays as [d, l]}<button type="button" class="day" class:on={dayOn(d)} aria-pressed={dayOn(d)} onclick={() => toggleDay(d)}>{l}</button>{/each}
          </div>
          {#if ep('schedule.days')}<span class="err">{ep('schedule.days')}</span>{/if}
          <div class="times">
            <div class="field"><label for="st">From</label><input id="st" class="input mono" type="time" bind:value={s.start} class:invalid={ep('schedule.start')} /><span class="err">{ep('schedule.start')}</span></div>
            <div class="field"><label for="en">Until</label><input id="en" class="input mono" type="time" value={s.end === '24:00' ? '00:00' : s.end} oninput={(e) => (s.end = (e.currentTarget as HTMLInputElement).value)} class:invalid={ep('schedule.end')} /><span class="err">{ep('schedule.end')}</span></div>
          </div>
          <span class="hint">{scheduleLabel({ ...s, end: s.end === '00:00' ? '24:00' : s.end })}, GateNova time ({tz}). {edit.r.action === 'pass' ? 'When it ends, the connections it let through are closed unless something else allows them.' : 'When it starts, the open connections it blocks are closed.'}</span>
        {/if}
      </div>
      <div class="row gap"><Toggle bind:checked={edit.r.enabled} label="Enabled" /><Toggle bind:checked={edit.r.log} label="Log matches" /></div>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

{#if testOpen}
  <Modal title="Test firewall rule match" onclose={() => (testOpen = false)} wide>
    <form class="stack" onsubmit={runTest}>
      <p class="muted small m0">Simulate a new packet entering an interface against the currently running firewall policy.</p>
      <div class="grid3">
        <div class="field"><label for="ti">Ingress interface</label>
          <select id="ti" class="input" bind:value={testForm.interface}>{#each ifaces as i}<option value={i.id}>{i.label}</option>{/each}</select></div>
        <div class="field"><label for="tp">Protocol</label>
          <select id="tp" class="input" bind:value={testForm.protocol}><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></div>
        {#if testForm.protocol !== 'icmp'}
          <div class="field"><label for="tpt">Destination port</label>
            <input id="tpt" class="input mono" type="number" min="1" max="65535" bind:value={testForm.dest_port} required /></div>
        {/if}
      </div>
      <div class="grid2">
        <div class="field"><label for="ts">Source IP</label><input id="ts" class="input mono" bind:value={testForm.source} placeholder="192.168.1.100" required /></div>
        <div class="field"><label for="td">Destination IP</label><input id="td" class="input mono" bind:value={testForm.destination} placeholder="1.1.1.1" required /></div>
      </div>
      {#if testErr}<div class="err">{testErr}</div>{/if}
      {#if testRes}
        <div class="match-res" class:pass={testRes.verdict === 'pass'} class:block={testRes.verdict === 'block'} class:reject={testRes.verdict === 'reject'}>
          <div class="row gap-sm">
            <span class="badge {actionBadge[testRes.verdict]}">{testRes.verdict === 'pass' ? 'Allowed' : testRes.verdict === 'block' ? 'Blocked' : 'Rejected'}</span>
            <b>{testRes.matched_by}</b>
            {#if testRes.evaluated > 0}<span class="muted small">({testRes.evaluated} {testRes.evaluated === 1 ? 'rule' : 'rules'} evaluated)</span>{/if}
          </div>
          <p class="muted small m0">{testRes.detail}</p>
        </div>
      {/if}
      <div class="row end gap-sm">
        <button type="button" class="btn" onclick={() => (testOpen = false)}>Close</button>
        <button type="submit" class="btn primary" disabled={testBusy}>{testBusy ? 'Testing…' : 'Evaluate'}</button>
      </div>
    </form>
  </Modal>
{/if}

<style>
  .m0 { margin: 0; }
  .sched { display: flex; flex-direction: column; gap: 10px; padding-top: 12px; border-top: 1px solid var(--border); }
  .days { display: grid; grid-template-columns: repeat(7, minmax(0, 52px)); gap: 6px; }
  .day { border: 1px solid var(--border-2); background: var(--field); color: var(--muted); border-radius: 999px; padding: 4px 0; font-size: 13px; cursor: pointer; text-align: center; }
  .day.on { background: var(--accent-soft); border-color: var(--accent); color: var(--accent-text); font-weight: 500; }
  .times { display: grid; grid-template-columns: repeat(2, minmax(0, 170px)); gap: 12px; }
  .when { display: flex; align-items: center; flex-wrap: wrap; gap: 3px 5px; margin-top: 3px; font-size: 12px; color: var(--muted); }
  .when :global(svg) { flex: none; }
  .when .state { padding: 0 6px; border-radius: 999px; background: var(--card-2); font-size: 11px; white-space: nowrap; }
  .when.now .state { background: var(--accent-soft); color: var(--accent-text); }
  .small { font-size: 13px; }
  .gap-sm { gap: 10px; flex-wrap: wrap; }
  .end { justify-content: flex-end; }
  .match-res { padding: 14px 16px; border-radius: var(--radius-sm); border: 1px solid var(--border-2); background: var(--card-2); display: flex; flex-direction: column; gap: 6px; }
  .match-res.pass { border-color: var(--green); background: var(--green-soft); }
  .match-res.block { border-color: var(--red); background: var(--red-soft); }
  .match-res.reject { border-color: var(--amber); background: var(--amber-soft); }
  .kpi-link { color: inherit; text-decoration: none; transition: background .12s; }
  .kpi-link:hover { background: var(--row-hover); color: inherit; }
  .posture { display: flex; align-items: center; gap: 8px; margin: -6px 0 12px; font-size: 12.5px; color: var(--muted); }
  .posture :global(svg) { color: var(--accent-text); flex: none; }
  .sys td { color: var(--muted); background: var(--card-2); }
  @media (max-width: 640px) { tr.sys { background: var(--card-2); } .sys td { background: none; } }
  .sys td :global(svg) { color: var(--dim); }
  .ord { width: 84px; }
  .ord-in { display: inline-flex; align-items: center; gap: 10px; }
  .idx { font-size: 12px; color: var(--dim); min-width: 14px; text-align: right; }
  .hits { white-space: nowrap; }
  .hsub { display: block; font-size: 11.5px; color: var(--dim); }
  @media (max-width: 640px) { .hsub { display: inline; margin-left: 6px; } }
  .logi { margin-left: 6px; color: var(--dim); display: inline-flex; vertical-align: middle; }
  .note { display: flex; gap: 8px; align-items: center; font-size: 13px; margin-top: 14px; }
  .gap { gap: 24px; }
</style>
