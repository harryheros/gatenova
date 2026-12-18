<script lang="ts">
  import { labels } from '../lib/labels'
  import { get, post } from '../lib/api'
  import { app, readOnly, saveCandidate, clone, fieldErr, uid, ask, toast } from '../lib/store.svelte'
  import { protoLabel, compact, bytes } from '../lib/format'
  import type { Rule, FieldError, FirewallStats, RuleCounter } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Tabs from '../components/Tabs.svelte'
  import Toggle from '../components/Toggle.svelte'
  import Endpoint from '../components/Endpoint.svelte'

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
    if (!(await ask('Reset firewall counters', 'Zero all nftables packet and byte hit counters? Active connections are not interrupted. This action is recorded in the audit log.', 'Reset counters', false))) return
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
      return `Default deny inbound · Anti-spoofing & bogon guard active${wanCfg?.allow_private ? '' : ' · Private-source guard active'}`
    }
    if (lanHere?.role === 'trusted') return `Trusted zone · Outbound allowed${guestNets.length ? ' · Guest networks isolated' : ''}${mgmtHere ? ' · Anti-lockout protected' : ''}`
    if (lanHere?.role === 'guest') return 'Guest zone · Internet access only · All local networks isolated'
    if (lanHere?.role === 'iot') return 'IoT zone · Internet access only · Blocked from reaching trusted LANs'
    return 'Custom zone · Default deny unmatched traffic'
  })
  function fmtHits(rc?: RuleCounter) {
    if (!rc || rc.packets === 0) return null
    return { pkts: compact(rc.packets), vol: bytes(rc.bytes) }
  }
  const ddHits = $derived(fmtHits(stats?.default_drop))

  let edit = $state<{ r: Rule; gi: number } | null>(null)
  let errs = $state<FieldError[]>([])

  function epLabel(v: string) {
    if (v === 'any') return 'Any'
    if (v === 'self') return 'This router'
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
  const actionBadge = { pass: 'green', block: 'red', reject: 'amber' } as const
</script>

<div class="page">
  <div class="page-head">
    <div><h1>Firewall Rules</h1><p>Rules apply to traffic entering an interface, top to bottom. The first match wins.</p></div>
    {#if !readOnly()}
      <div class="actions">
        <button class="btn" disabled={resetting} onclick={resetCounters}><Icon name="refresh" size={15} />{resetting ? 'Resetting…' : 'Reset counters'}</button>
        <button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add rule</button>
      </div>
    {/if}
  </div>

  <section class="card kpi-strip" aria-label="Firewall posture">
    <div class="kpi">
      <span class="kk">Engine</span>
      <span class="kv ok"><span class="dot green"></span>nftables Active</span>
      <span class="ks">{app.status?.firewall.offload ?? c.system.flow_offload ? 'Flowtable fast-path on' : 'Standard kernel path'}</span>
    </div>
    <div class="kpi">
      <span class="kk">Blocked Packets</span>
      <span class="kv">{compact(totalBlockedPkts)}</span>
      <span class="ks">{totalBlockedBytes ? `${bytes(totalBlockedBytes)} dropped` : 'Default deny & WAN guard'}</span>
    </div>
    <div class="kpi">
      <span class="kk">WAN Guard</span>
      <span class="kv">{compact(stats?.wan_guard.packets ?? 0)}</span>
      <span class="ks">Spoofed, bogon &amp; IP-option drops</span>
    </div>
    <div class="kpi">
      <span class="kk">Active Policy</span>
      <span class="kv">{enabledRules} {enabledRules === 1 ? 'rule' : 'rules'}</span>
      <span class="ks">{enabledForwards} port {enabledForwards === 1 ? 'forward' : 'forwards'} · {c.firewall.aliases.length} {c.firewall.aliases.length === 1 ? 'alias' : 'aliases'}</span>
    </div>
  </section>

  <Tabs {tabs} bind:active={tab} />
  <div class="posture"><Icon name="firewall" size={14} /><span>{zonePosture}</span></div>

  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th style="width:84px"></th><th>Action</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Port</th><th>Hits</th><th>Description</th><th></th></tr></thead>
      <tbody>
        {#if cur?.kind === 'lan' && mgmtHere}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>TCP</td><td>Any</td><td>This router</td><td class="mono">80, {c.management.https_port}</td><td class="muted">—</td><td class="muted">Anti-lockout: web interface always reachable</td><td></td></tr>
        {/if}
        {#if cur?.kind === 'lan'}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>DNS, DHCP, ICMP</td><td>Any</td><td>This router</td><td class="mono">53, 67</td><td class="muted">—</td><td class="muted">Essential router services (DNS, DHCP, ICMP)</td><td></td></tr>
        {/if}
        {#if cur?.kind === 'wan'}
          {@const wanCfg = c.wans.find(w => w.id === tab)}
          {@const wgHits = fmtHits(stats?.wan_guard)}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Local subnets, reserved ranges</td><td>Any</td><td>—</td>
            <td class="hits">{#if wgHits}<span class="mono">{wgHits.pkts}</span><span class="hsub">{wgHits.vol}</span>{:else}<span class="muted">0</span>{/if}</td>
            <td class="muted">Bogon, spoofed, and IP-option packets</td><td></td></tr>
          {#if !wanCfg?.allow_private}
            <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Private networks</td><td>Any</td><td>—</td><td class="muted">—</td><td class="muted">Except this WAN's local subnet (<a href="#/interfaces/wan">change</a>)</td><td></td></tr>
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
            <td>{r.description || '—'}</td>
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
            <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge red">Block</span></td><td>Any</td><td>Any</td><td>{guestNets.map(g => g.name).join(', ')}</td><td>—</td><td class="muted">—</td><td class="muted">Guest networks are isolated</td><td></td></tr>
          {/if}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>Any</td><td>Any</td><td>Any</td><td>—</td><td class="muted">—</td><td class="muted">Trusted network: all remaining traffic allowed (<a href={tab === 'wg' ? '#/vpn/wireguard' : '#/interfaces/lan'}>change</a>)</td><td></td></tr>
        {:else if lanHere?.role === 'guest' || lanHere?.role === 'iot'}
          <tr class="sys"><td><Icon name="lock" size={15} /></td><td><span class="badge green">Pass</span></td><td>Any</td><td>Any</td><td>Internet</td><td>—</td><td class="muted">—</td><td class="muted">{lanHere.role === 'guest' ? 'Guest' : 'IoT'} network: internet only (<a href="#/interfaces/lan">change</a>)</td><td></td></tr>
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
      <div class="row gap"><Toggle bind:checked={edit.r.enabled} label="Enabled" /><Toggle bind:checked={edit.r.log} label="Log matches" /></div>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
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
