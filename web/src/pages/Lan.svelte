<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { app, readOnly, saveCandidate, clone, fieldErr, ask } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { LAN, NIC, FieldError, Device, Role } from '../lib/types'
  import { ifName, roles, roleOf } from '../lib/net'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  let nics = $state<NIC[]>([])
  let nicsFailed = $state(false)
  get<NIC[]>('/v1/nics').then(n => (nics = n)).catch(() => (nicsFailed = true))
  let devices = $state<Device[]>([])
  get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {})
  const lans = $derived(app.rs!.candidate.lans)
  // Ports a WAN or the set-top box (IPTV) has.
  const taken = $derived.by(() => {
    const tv = app.rs!.candidate.iptv
    return new Set([...app.rs!.candidate.wans.map(w => w.device), ...(tv?.enabled && tv.port ? [tv.port] : [])])
  })
  const lanPorts = $derived(nics.filter(n => !taken.has(n.name)))
  let edit = $state<{ l: LAN; index: number; origName: string; tagged: boolean } | null>(null)
  let errs = $state<FieldError[]>([])

  function lanStatus(id: string) { return app.status?.lans.find(l => l.id === id) }
  function freeThird(): number {
    const used = new Set(lans.map(l => l.address.split('.')[2]))
    for (const n of [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]) if (!used.has(String(n))) return n
    let n = 101
    while (used.has(String(n))) n++
    return n
  }
  function newLAN(role: Role): LAN {
    const base = role === 'trusted' ? 'lan' : role
    let id = base, k = 2
    while ([...lans, ...app.rs!.candidate.wans].some(x => x.id === id)) id = base + k++
    const third = freeThird()
    const name = { trusted: 'LAN', iot: 'IoT', guest: 'Guest', custom: 'Network' }[role] + (id === base ? '' : ' ' + (k - 1))
    const busy = new Set(lans.flatMap(l => (l.vlan && l.parent ? [...l.devices, l.parent] : l.devices)))
    const free = lanPorts.find(n => !busy.has(n.name))
    return { id, name, role, devices: free ? [free.name] : [], vlan: free ? undefined : third, parent: free ? undefined : lans[0]?.devices[0],
      address: `192.168.${third}.1/24`,
      dhcp: { enabled: true, start: `192.168.${third}.20`, end: `192.168.${third}.250`, lease_hours: role === 'guest' ? 4 : 12, static_leases: [], dns: [] },
      ipv6: { enabled: true, subnet_id: lans.length } }
  }
  let picking = $state(false)
  function open(l: LAN | null, index: number, role: Role = 'trusted') {
    errs = []; picking = false
    const x = clone(l ?? newLAN(role))
    edit = { l: x, index, origName: x.name, tagged: !!x.vlan }
  }
  async function save() {
    if (!edit) return
    const l = clone(edit.l), idx = edit.index
    if (edit.tagged) { l.devices = []; l.vlan = Number(l.vlan) || 0 }
    else { delete l.vlan; delete l.parent }
    errs = await saveCandidate(c => {
      if (idx < 0) c.lans.push(l)
      else {
        const old = c.lans[idx]
        // Keep the DHCP pool inside the subnet when the /24 changes.
        const o = old.address.match(/^(\d+\.\d+\.\d+)\.\d+\/24$/), n = l.address.match(/^(\d+\.\d+\.\d+)\.\d+\/24$/)
        if (o && n && o[1] !== n[1]) {
          const from = o[1] + '.', to = n[1] + '.'
          const swap = (ip: string) => ip.startsWith(from) ? to + ip.slice(from.length) : ip
          l.dhcp.start = swap(l.dhcp.start); l.dhcp.end = swap(l.dhcp.end)
          l.dhcp.static_leases = l.dhcp.static_leases.map(s => ({ ...s, ip: swap(s.ip) }))
        }
        c.lans[idx] = l
      }
      // Guest and IoT networks never reach the web interface; guests cannot use UPnP.
      if (l.role === 'guest' || l.role === 'iot') c.management.allow_lans = c.management.allow_lans.filter(x => x !== l.id)
      if (l.role === 'guest' && c.upnp) c.upnp.lans = c.upnp.lans.filter(x => x !== l.id)
    })
    if (!errs.length) edit = null
  }
  async function remove(i: number) {
    if (!(await ask('Delete network', `Delete ${lans[i].name}? Its firewall rules are removed too.`, 'Delete'))) return
    const id = lans[i].id
    await saveCandidate(c => {
      c.lans.splice(i, 1)
      c.firewall.rules = c.firewall.rules.filter(r => r.interface !== id && r.source !== id + '-net' && r.destination !== id + '-net')
      c.management.allow_lans = c.management.allow_lans.filter(x => x !== id)
      if (c.upnp) c.upnp.lans = c.upnp.lans.filter(x => x !== id)
      c.policy_routes = (c.policy_routes ?? []).filter(r => r.source !== id + '-net' && r.destination !== id + '-net')
      if (c.ha?.virtual_ips) c.ha.virtual_ips = c.ha.virtual_ips.filter(v => v.interface !== id)
    })
  }
  const p = (f: string) => fieldErr(errs, `lans[${edit!.index < 0 ? lans.length : edit!.index}].${f}`)
  const webUI = (l: LAN, i: number) => i === 0 || app.rs!.candidate.management.allow_lans.includes(l.id)
  const portsOf = (l: LAN) => l.vlan ? [l.parent ?? ''] : l.devices
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />LAN</h1><p>Local networks, bridged switch ports, and VLANs.</p></div>
    {#if !readOnly()}<div class="actions"><button class="btn primary" onclick={() => (picking = true)}><Icon name="plus" size={16} />Add network</button></div>{/if}
  </div>
  {#if nicsFailed}<div class="callout warn"><Icon name="alert" /><div>GateNova's network ports could not be read. Reload the page to try again.</div></div>{/if}
  <div class="cards">
    {#each lans as l, i}
      {@const st = lanStatus(l.id)}
      {@const r = roleOf(l.role)}
      <div class="card lcard">
        <div class="ltop">
          <span class="ic r-{l.role}"><SectionIcon name={l.vlan ? 'tag' : 'lan'} size={22} /></span>
          <div class="grow"><div class="nm">{l.name}</div><div class="muted small mono">{ifName(l)}</div></div>
          <span class="badge {r.badge}">{r.label}</span>
        </div>
        <dl>
          <dt>Address</dt><dd class="mono">{l.address}</dd>
          <dt>{l.vlan ? 'VLAN' : 'Ports'}</dt>
          <dd>{#if l.vlan}<span class="badge">ID {l.vlan}</span><span class="muted">on</span>{/if}{#each portsOf(l) as d}{@const n = nics.find(x => x.name === d)}<span class="badge port" title={n?.mac}><span class="dot" class:green={n?.carrier}></span>{d}</span>{/each}</dd>
          <dt>DHCP</dt><dd>{!l.dhcp.enabled ? 'Off' : l.dhcp.mode === 'relay' ? `Relay to ${(l.dhcp.relay ?? []).join(', ')}` : `${l.dhcp.start} – ${l.dhcp.end}`}</dd>
          <dt>IPv6</dt><dd class="mono">{l.ipv6.enabled ? (st?.ipv6[0] ?? 'Waiting for prefix') : 'Off'}</dd>
          <dt>Devices</dt><dd><a href="#/status/devices">{devices.filter(d => d.lan === l.id && d.online).length} online</a><span class="muted">· {l.dhcp.static_leases.length} fixed</span></dd>
          <dt>Web interface</dt><dd>{webUI(l, i) ? 'Allowed' : 'Blocked'}</dd>
        </dl>
        <div class="row">
          {#if !readOnly()}<button class="btn sm" onclick={() => open(l, i)}><Icon name="edit" size={15} />Edit</button>{/if}
          <a class="btn ghost sm" href="#/services/dhcp">DHCP settings</a>
          {#if i > 0 && !readOnly()}<button class="btn ghost sm icon" title="Delete" onclick={() => remove(i)}><Icon name="trash" size={15} /></button>{/if}
        </div>
      </div>
    {/each}
  </div>
</div>

{#if picking}
  <Modal title="Add network" onclose={() => (picking = false)}>
    <p class="muted lead">Select a network role. You can change it later.</p>
    <div class="roles">
      {#each roles as r}
        <button class="role" onclick={() => open(null, -1, r.id)}>
          <span class="ic r-{r.id}"><SectionIcon name={r.icon} size={20} /></span>
          <span><b>{r.label}</b><span class="muted">{r.blurb}</span></span>
          <Icon name="chevron" size={16} />
        </button>
      {/each}
    </div>
  </Modal>
{/if}

{#if edit}
  <Modal title={edit.index < 0 ? `Add ${roleOf(edit.l.role).label} network` : `Edit ${edit.origName}`} onclose={() => (edit = null)}>
    <div class="stack">
      <div class="grid2">
        <div class="field"><label for="n">Name</label><input id="n" class="input" bind:value={edit.l.name} class:invalid={p('name')} /><span class="err">{p('name')}</span></div>
        <div class="field"><label for="a">Address / prefix</label><input id="a" class="input mono" bind:value={edit.l.address} class:invalid={p('address')} /><span class="err">{p('address')}</span></div>
      </div>
      <div class="field"><span class="label">Role</span>
        <div class="seg wide" role="radiogroup" aria-label="Role">
          {#each roles as r}
            <button type="button" role="radio" aria-checked={edit.l.role === r.id} class:on={edit.l.role === r.id}
              disabled={edit.index === 0 && (r.id === 'guest' || r.id === 'iot')} onclick={() => (edit!.l.role = r.id)}>{r.label}</button>
          {/each}
        </div>
        <span class="hint">{roleOf(edit.l.role).blurb}{edit.index === 0 ? ' The primary LAN always reaches the web interface.' : ''}</span>
        <span class="err">{p('role')}</span>
      </div>
      <div class="field"><span class="label">Connection</span>
        <div class="seg" role="radiogroup" aria-label="Connection">
          <button type="button" role="radio" aria-checked={!edit.tagged} class:on={!edit.tagged} onclick={() => (edit!.tagged = false)}>Own ports</button>
          <button type="button" role="radio" aria-checked={edit.tagged} class:on={edit.tagged} disabled={edit.index === 0}
            onclick={() => { edit!.tagged = true; edit!.l.vlan ||= freeThird(); edit!.l.parent ||= lans[0]?.devices[0] }}>VLAN</button>
        </div>
      </div>
      {#if !edit.tagged}
        <div class="field"><span class="label">Ports</span>
          <div class="ports">
            {#each lanPorts as n}
              {@const other = lans.some((x, j) => j !== edit!.index && x.devices.includes(n.name))}
              <label class="port" class:dis={other}><input type="checkbox" value={n.name} bind:group={edit.l.devices} disabled={other} /><span>{n.name}</span><span class="dot" class:green={n.carrier}></span></label>
            {/each}
          </div>
          <span class="err">{p('devices')}</span>
        </div>
      {:else}
        <div class="grid2">
          <div class="field"><label for="vp">Parent port</label>
            <select id="vp" class="input" bind:value={edit.l.parent} class:invalid={p('parent')}>
              {#each lanPorts as n}<option value={n.name}>{n.name}{lans.find(x => x.devices.includes(n.name)) ? ` (with ${lans.find(x => x.devices.includes(n.name))!.name})` : ''}</option>{/each}
            </select>
            <span class="err">{p('parent')}</span>
          </div>
          <div class="field"><label for="vid">VLAN ID</label><input id="vid" class="input mono" type="number" min="1" max="4094" bind:value={edit.l.vlan} class:invalid={p('vlan')} /><span class="err">{p('vlan')}</span></div>
        </div>
        <span class="hint">Configure the matching VLAN ID on your switch or access point. Untagged traffic on the parent port remains on its assigned network.</span>
      {/if}
      <div class="row gap"><Toggle bind:checked={edit.l.ipv6.enabled} label="IPv6 (router advertisements, SLAAC)" />
        {#if edit.l.ipv6.enabled}<div class="field subid"><div class="row"><label for="v6s" class="muted small">Subnet ID</label><input id="v6s" class="input narrow" type="number" min="0" max="255" bind:value={edit.l.ipv6.subnet_id} class:invalid={p('ipv6.subnet_id')} /></div><span class="err">{p('ipv6.subnet_id')}</span></div>{/if}
      </div>
      {#if edit.index === 0}<div class="callout"><Icon name="info" /><div>If you change the primary LAN address, open the new address in your browser after applying to confirm the change.</div></div>{/if}
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(340px, 100%), 1fr)); gap: 18px; }
  .lcard { padding: 20px; display: flex; flex-direction: column; gap: 14px; }
  .ltop { display: flex; gap: 12px; align-items: center; }
  .ic { width: 42px; height: 42px; border-radius: 11px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); flex: none; }
  .ic.r-iot { background: var(--violet-soft); color: var(--violet-text); }
  .ic.r-guest { background: var(--amber-soft); color: var(--amber-text); }
  .ic.r-custom { background: var(--card-2); color: var(--muted); }
  .nm { font-weight: 600; font-size: 16px; }
  dl { display: grid; grid-template-columns: 94px minmax(0, 1fr); gap: 8px 12px; margin: 0; font-size: 13.5px; }
  dt { color: var(--muted); }
  dd { margin: 0; display: flex; gap: 6px; flex-wrap: wrap; align-items: center; min-width: 0; overflow-wrap: anywhere; }
  .port .dot { width: 6px; height: 6px; box-shadow: none; }
  .ports { display: flex; flex-wrap: wrap; gap: 8px; }
  .port { display: inline-flex; align-items: center; gap: 8px; padding: 8px 12px; border: 1px solid var(--border-2); border-radius: 10px; background: var(--field); cursor: pointer; }
  .port.dis { opacity: .45; cursor: default; }
  .gap { gap: 18px; flex-wrap: wrap; }
  .narrow { width: 90px; }
  .seg.wide { display: flex; align-self: stretch; }
  .seg.wide button { flex: 1; }
  .lead { margin: 0 0 14px; }
  .roles { display: flex; flex-direction: column; gap: 10px; }
  .role { display: flex; align-items: center; gap: 14px; padding: 14px; border-radius: 12px; border: 1px solid var(--border-2); background: var(--field); color: inherit; text-align: left; cursor: pointer; }
  .role:hover { border-color: var(--accent); }
  .role > span:nth-child(2) { flex: 1; display: flex; flex-direction: column; gap: 2px; font-size: 13px; }
  .role b { font-size: 14.5px; }
  .role > :global(svg:last-child) { color: var(--dim); }
  @media (max-width: 640px) { .lcard { padding: 14px; } }
</style>
