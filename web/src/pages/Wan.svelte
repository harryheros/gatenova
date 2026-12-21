<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { app, saveCandidate, clone, fieldErr, ask, refreshStatus, readOnly } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import { typeLabel, since, bps } from '../lib/format'
  import { wanTag, setWanTag, wanLower } from '../lib/net'
  import type { WAN, NIC, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  let nics = $state<NIC[]>([])
  $effect(() => { const t = setInterval(() => { if (!document.hidden) refreshStatus() }, 3000); return () => clearInterval(t) })
  let nicsFailed = $state(false)
  get<NIC[]>('/v1/nics').then(n => (nics = n)).catch(() => (nicsFailed = true))

  const wans = $derived(app.rs!.candidate.wans)
  const tv = $derived(app.rs!.candidate.iptv)
  const used = $derived(new Set([...app.rs!.candidate.wans.map(w => w.device), ...app.rs!.candidate.lans.flatMap(l => (l.vlan && l.parent ? [...l.devices, l.parent] : l.devices)), ...(tv?.enabled && tv.port ? [tv.port] : [])]))
  let edit = $state<{ w: WAN; index: number; title: string } | null>(null)
  let errs = $state<FieldError[]>([])
  let dnsText = $state('')
  let tag = $state<number | undefined>()

  function status(id: string) { return app.status?.wans.find(w => w.id === id) }
  function linkSpeed(n: NIC) { return n.carrier ? (n.speed_mbps >= 1000 ? `${n.speed_mbps / 1000} Gb/s` : `${n.speed_mbps} Mb/s`) : 'No link' }

  function newWAN(): WAN {
    let n = 1
    while ([...wans, ...app.rs!.candidate.lans].some(x => x.id === 'wan' + n)) n++
    const free = nics.find(x => !used.has(x.name))?.name ?? ''
    return { id: 'wan' + n, name: 'WAN ' + n, device: free, type: 'dhcp', enabled: true, ipv6: { enabled: false, prefix_hint: 56 },
      priority: wans.length + 1, weight: 1, monitor: ['1.1.1.1', '8.8.8.8'], qos: { enabled: false, download_mbps: 0, upload_mbps: 0 } }
  }
  function open(w: WAN | null, index: number) {
    errs = []
    const c = clone(w ?? newWAN())
    c.pppoe ??= { username: '', password: '', service: '', vlan: 0 }
    c.static ??= { address: '', gateway: '', dns: [] }
    dnsText = c.static.dns.join(', ')
    tag = wanTag(c) || undefined
    edit = { w: c, index, title: index < 0 ? 'Add WAN' : `Edit ${c.name}` }
  }
  async function save() {
    if (!edit) return
    const w = clone(edit.w)
    setWanTag(w, Number(tag) || 0) // a number input: a number, or undefined when empty
    if (w.type !== 'pppoe') delete w.pppoe
    if (w.type !== 'static') delete w.static
    else w.static!.dns = dnsText.split(/[\s,]+/).filter(Boolean)
    if (!w.mtu) delete w.mtu
    if (!w.mac) delete w.mac
    if (!w.allow_private) delete w.allow_private
    const idx = edit.index
    errs = await saveCandidate(c => { if (idx < 0) c.wans.push(w); else c.wans[idx] = w })
    if (!errs.length) edit = null
  }
  async function remove(i: number) {
    const id = wans[i].id
    const tvOff = tv?.enabled && tv.wan === id ? ' IPTV, which uses its port, is turned off.' : ''
    if (!(await ask('Delete WAN', `Delete ${wans[i].name}? Its firewall rules are removed too.${tvOff}`, 'Delete'))) return
    await saveCandidate(c => {
      c.wans.splice(i, 1)
      c.firewall.rules = c.firewall.rules.filter(r => r.interface !== id)
      c.port_forwards.forEach(p => { if (p.wan === id) p.wan = 'any' })
      c.policy_routes = (c.policy_routes ?? []).filter(r => r.wan !== id)
      c.ddns = (c.ddns ?? []).filter(d => d.wan !== id)
      if (c.upnp && c.upnp.wan === id) c.upnp.wan = c.wans[0]?.id ?? ''
      if (c.ha?.virtual_ips) c.ha.virtual_ips = c.ha.virtual_ips.filter(v => v.interface !== id)
      if (c.iptv?.wan === id) c.iptv.enabled = false
    })
  }
  async function toggle(i: number, v: boolean) { await saveCandidate(c => { c.wans[i].enabled = v }) }
  const p = (f: string) => fieldErr(errs, `wans[${edit!.index < 0 ? wans.length : edit!.index}].${f}`)
  const vlanPath = () => (edit!.w.type === 'pppoe' ? 'pppoe.vlan' : 'vlan')
  const dnsErr = () => {
    const base = `wans[${edit!.index < 0 ? wans.length : edit!.index}].static.dns`
    return fieldErr(errs, base) || errs.find(x => x.path.startsWith(base + '['))?.message || ''
  }
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />WAN</h1><p>Internet connections. Configure failover and load balancing under <a href="#/routing/gateways">Routing › Gateways</a>.</p></div>
    <div class="actions"><button class="btn primary" disabled={readOnly()} onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add WAN</button></div>
  </div>

{#if nicsFailed}<div class="callout warn"><Icon name="alert" /><div>GateNova's network ports could not be read. Reload the page to try again.</div></div>{/if}
  <div class="cards">
    {#each wans as w, i}
      {@const st = status(w.id)}
      {@const nic = nics.find(n => n.name === w.device)}
      <div class="card wcard" class:off={!w.enabled}>
        <div class="wtop">
          <span class="ic"><SectionIcon name="globe" size={23} /></span>
          <div class="grow"><div class="nm">{w.name}</div><div class="muted small">{typeLabel[w.type]} · {w.type === 'pppoe' ? `ppp-${w.id} over ${wanLower(w)}` : wanLower(w)}</div></div>
          <Toggle checked={w.enabled} ariaLabel={`${w.name} enabled`} disabled={readOnly()} onchange={(v) => toggle(i, v)} />
        </div>
        <dl>
          <dt>Status</dt><dd>
            {#if !w.enabled}<span class="badge">Disabled</span>
            {:else if st?.state === 'up'}<span class="badge green"><span class="dot green"></span>Up</span><span class="muted">{since(st.since)} · {st.latency_ms.toFixed(1)} ms</span>
            {:else if st?.state === 'down'}<span class="badge red">Down</span>{#if st.since}<span class="muted">for {since(st.since)}</span>{/if}
            {:else if st?.state === 'connecting'}<span class="badge amber">Connecting</span>
            {:else}<span class="badge amber">Not applied</span>{/if}</dd>
          <dt>IPv4</dt><dd class="mono">{st?.ipv4 || '—'}</dd>
          <dt>IPv6</dt><dd class="mono">{#if !w.ipv6.enabled}<span class="muted">Off</span>{:else if st?.ipv6.length}{st.ipv6[0]}{:else}<span class="muted">Waiting for prefix (/{w.ipv6.prefix_hint})</span>{/if}</dd>
          <dt>Traffic</dt><dd>{#if st?.state === 'up'}↓ {bps(st.rx_bps)} · ↑ {bps(st.tx_bps)}{:else}<span class="muted">—</span>{/if}</dd>
          <dt>Port</dt><dd><span class="mono">{w.device}</span>{#if nic}<span class="muted">{linkSpeed(nic)} · <span class="mono">{w.mac || nic.mac}</span></span>{/if}</dd>
          <dt>Priority</dt><dd>{w.priority}{w.priority === 1 ? ' (primary)' : ''}{#if w.qos.enabled}<span class="muted">· QoS {w.qos.download_mbps}/{w.qos.upload_mbps} Mbps</span>{/if}</dd>
        </dl>
        <div class="wact">
          <button class="btn sm" disabled={readOnly()} onclick={() => open(w, i)}><Icon name="edit" size={15} />Edit</button>
          {#if wans.length > 1}<button class="btn ghost sm" disabled={readOnly()} onclick={() => remove(i)}><Icon name="trash" size={15} />Delete</button>{/if}
        </div>
      </div>
    {/each}
  </div>
</div>

{#if edit}
  <Modal title={edit.title} onclose={() => (edit = null)} wide>
    <div class="stack">
      <div class="grid3">
        <div class="field"><label for="n">Name</label><input id="n" class="input" bind:value={edit.w.name} class:invalid={p('name')} /><span class="err">{p('name')}</span></div>
        <div class="field"><label for="d">Port</label>
          <select id="d" class="input" bind:value={edit.w.device} class:invalid={p('device')}>
            {#each nics as n}<option value={n.name} disabled={used.has(n.name) && n.name !== (edit.index >= 0 ? wans[edit.index].device : '')}>{n.name} · {n.mac} · {linkSpeed(n)}</option>{/each}
            {#if !nics.some(n => n.name === edit!.w.device)}<option value={edit.w.device}>{edit.w.device || 'Select a port'}</option>{/if}
          </select><span class="err">{p('device')}</span></div>
        <div class="field"><label for="v">VLAN tag</label><input id="v" class="input" type="number" min="1" max="4094" bind:value={tag} placeholder="None" class:invalid={p(vlanPath())} /><span class="hint">Only if your ISP requires one.</span><span class="err">{p(vlanPath())}</span></div>
      </div>
      <div class="field"><span class="label">Connection type</span>
        <div class="seg" role="radiogroup" aria-label="Connection type">{#each ['dhcp', 'pppoe', 'static'] as t}<button role="radio" aria-checked={edit.w.type === t} class:on={edit.w.type === t} onclick={() => (edit!.w.type = t as WAN['type'])}>{typeLabel[t]}</button>{/each}</div>
      </div>
      {#if edit.w.type === 'pppoe' && edit.w.pppoe}
        <div class="grid3">
          <div class="field"><label for="pu">Username</label><input id="pu" class="input" autocomplete="off" bind:value={edit.w.pppoe.username} class:invalid={p('pppoe.username')} /><span class="err">{p('pppoe.username')}</span></div>
          <div class="field"><label for="pp">Password</label><input id="pp" class="input" type="password" autocomplete="off" bind:value={edit.w.pppoe.password} class:invalid={p('pppoe.password')} /><span class="err">{p('pppoe.password')}</span></div>
          <div class="field"><label for="ps">Service name</label><input id="ps" class="input" bind:value={edit.w.pppoe.service} placeholder="Optional" /></div>
        </div>
      {/if}
      {#if edit.w.type === 'static' && edit.w.static}
        <div class="grid3">
          <div class="field"><label for="sa">Address / prefix</label><input id="sa" class="input mono" placeholder="203.0.113.10/24" bind:value={edit.w.static.address} class:invalid={p('static.address')} /><span class="err">{p('static.address')}</span></div>
          <div class="field"><label for="sg">Gateway</label><input id="sg" class="input mono" placeholder="203.0.113.1" bind:value={edit.w.static.gateway} class:invalid={p('static.gateway')} /><span class="err">{p('static.gateway')}</span></div>
          <div class="field"><label for="sd">DNS servers</label><input id="sd" class="input mono" placeholder="Optional" bind:value={dnsText} class:invalid={dnsErr()} /><span class="err">{dnsErr()}</span></div>
        </div>
      {/if}
      <div class="section-title">IPv6</div>
      <div class="row wrap">
        <Toggle bind:checked={edit.w.ipv6.enabled} label="Request an IPv6 prefix (DHCPv6-PD)" />
        {#if edit.w.ipv6.enabled}
          <div class="row"><span class="muted small">Prefix size</span>
            <select class="input narrow" bind:value={edit.w.ipv6.prefix_hint}>{#each [48, 56, 60, 64] as n}<option value={n}>/{n}</option>{/each}</select></div>
        {/if}
      </div>
      <details open={Boolean(edit.w.mtu || edit.w.mac || edit.w.allow_private || p('mtu') || p('mac'))}>
        <summary>Advanced</summary>
        <div class="grid2 adv">
          <div class="field"><label for="mtu">MTU</label><input id="mtu" class="input" type="number" bind:value={edit.w.mtu} placeholder={edit.w.type === 'pppoe' ? '1492' : '1500'} class:invalid={p('mtu')} /><span class="err">{p('mtu')}</span></div>
          <div class="field"><label for="mac">MAC address override</label><input id="mac" class="input mono" bind:value={edit.w.mac} placeholder="Use hardware MAC" class:invalid={p('mac')} /><span class="err">{p('mac')}</span></div>
        </div>
        <label class="check adv"><input type="checkbox" checked={!edit.w.allow_private} onchange={(e) => (edit!.w.allow_private = !e.currentTarget.checked)} />
          <span><b>Block private networks</b><span class="hint">New connections from private (10/8, 172.16/12, 192.168/16), shared (100.64/10), and link-local addresses are dropped, except from this link's own subnet (a modem in front of GateNova). Turn off only if a larger private network beyond the modem must reach your port forwards.</span></span></label>
      </details>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(320px, 100%), 1fr)); gap: 18px; }
  .wcard { padding: 20px; display: flex; flex-direction: column; gap: 14px; }
  .wcard.off { opacity: .65; }
  .wtop { display: flex; gap: 12px; align-items: center; }
  .ic { width: 42px; height: 42px; border-radius: 11px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); flex: none; }
  .nm { font-weight: 600; font-size: 16px; }
  dl { display: grid; grid-template-columns: 90px minmax(0, 1fr); gap: 8px 12px; margin: 0; font-size: 13.5px; }
  dt { color: var(--muted); }
  dd { margin: 0; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; min-width: 0; overflow-wrap: anywhere; }
  .wact { display: flex; gap: 8px; }
  .wrap { flex-wrap: wrap; gap: 18px; }
  .narrow { width: 96px; }
  details summary { cursor: pointer; color: var(--muted); font-size: 13px; }
  .check { display: flex; gap: 10px; align-items: flex-start; cursor: pointer; margin-top: 14px; }
  .check input { margin-top: 3px; flex: none; }
  .check > span { display: flex; flex-direction: column; gap: 3px; font-size: 13.5px; }
  .check .hint { font-size: 12px; color: var(--dim); }
  .adv { margin-top: 12px; }
  @media (max-width: 640px) { .wcard { padding: 14px; } }
</style>
