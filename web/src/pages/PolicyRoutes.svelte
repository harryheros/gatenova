<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { app, saveCandidate, clone, fieldErr, uid, ask, readOnly } from '../lib/store.svelte'
  import type { FieldError, PolicyRoute } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'
  import Endpoint from '../components/Endpoint.svelte'

  const c = $derived(app.rs!.candidate)
  const policies = $derived(c.policy_routes ?? [])
  const wans = $derived(c.wans)
  const gateways = $derived([
    ...c.wans.map(w => ({ id: w.id, name: w.name, enabled: w.enabled, vpn: false })),
    ...(c.wireguard?.enabled ? [{ id: 'wg', name: 'WireGuard Tunnel', enabled: true, vpn: true }] : []),
  ])
  const portAliases = $derived(c.firewall.aliases.filter(a => a.type === 'ports'))

  let edit = $state<{ r: PolicyRoute; index: number; title: string } | null>(null)
  let errs = $state<FieldError[]>([])

  function wanName(id: string) {
    if (id === 'wg') return 'WireGuard Tunnel'
    return wans.find(w => w.id === id)?.name ?? id
  }
  function epLabel(v: string) {
    if (!v || v === 'any') return 'Any'
    if (v === 'wg-net') return 'WireGuard'
    if (v.endsWith('-net')) return (c.lans.find(l => l.id + '-net' === v)?.name ?? v) + ' net'
    if (v.startsWith('alias:')) return v.slice(6)
    return v
  }
  function protoLabel(r: PolicyRoute) {
    const p = r.protocol === 'any' ? 'Any' : r.protocol.toUpperCase()
    if (!r.dest_port) return p
    return `${p} · ${r.dest_port.startsWith('alias:') ? r.dest_port.slice(6) : r.dest_port}`
  }

  function open(r: PolicyRoute | null, index: number) {
    errs = []
    const item: PolicyRoute = clone(r ?? {
      id: uid('pr'), name: '', enabled: true, source: 'any', destination: 'any',
      protocol: 'any', dest_port: '', wan: wans[0]?.id ?? '', fallback: 'default',
    })
    edit = { r: item, index, title: index < 0 ? 'Add policy route' : `Edit ${item.name || 'policy route'}` }
  }

  async function save() {
    if (!edit) return
    const r = clone(edit.r)
    if (r.protocol !== 'tcp' && r.protocol !== 'udp' && r.protocol !== 'tcp/udp') r.dest_port = ''
    const i = edit.index
    errs = await saveCandidate(cf => {
      cf.policy_routes ??= []
      if (i < 0) cf.policy_routes.push(r)
      else cf.policy_routes[i] = r
    })
    if (!errs.length) edit = null
  }

  async function remove(i: number) {
    if (!(await ask('Delete policy route', `Delete "${policies[i].name}"? Matching traffic will use default multi-WAN routing.`, 'Delete'))) return
    await saveCandidate(cf => { cf.policy_routes.splice(i, 1) })
  }

  async function toggle(i: number, v: boolean) {
    await saveCandidate(cf => { cf.policy_routes[i].enabled = v })
  }

  async function move(i: number, d: number) {
    const j = i + d
    if (j < 0 || j >= policies.length) return
    await saveCandidate(cf => {
      const [item] = cf.policy_routes.splice(i, 1)
      cf.policy_routes.splice(j, 0, item)
    }, 'Order updated. Apply when ready.')
  }

  const e = (f: string) => edit ? fieldErr(errs, `policy_routes[${edit.index < 0 ? policies.length : edit.index}].${f}`) : ''
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Policy Routes</h1><p>Steer outbound IPv4 traffic from specific networks, hosts, or ports through a chosen WAN or WireGuard tunnel. Rules are checked top to bottom; first match wins.</p></div>
    {#if !readOnly()}
      <div class="actions"><button class="btn primary" disabled={!gateways.length} onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add policy</button></div>
    {/if}
  </div>

  {#if gateways.length < 2}
    <div class="callout info-gap"><Icon name="info" /><div>You currently have one outbound gateway configured. Add a second WAN under <a href="#/interfaces/wan">Interfaces › WAN</a> or enable <a href="#/vpn/wireguard">VPN › WireGuard</a> to steer traffic between lines, or use a kill switch to block traffic when the gateway goes down.</div></div>
  {/if}

  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th style="width:60px"></th><th>Name</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Target Gateway</th><th>When down</th><th></th></tr></thead>
      <tbody>
        {#each policies as r, i}
          {@const gw = gateways.find(x => x.id === r.wan)}
          <tr class:off={!r.enabled}>
            <td><Toggle checked={r.enabled} ariaLabel={`Enable policy ${r.name}`} disabled={readOnly()} onchange={(v) => toggle(i, v)} /></td>
            <td><b>{r.name}</b></td>
            <td class="mono">{epLabel(r.source)}</td>
            <td class="mono">{epLabel(r.destination)}</td>
            <td class="mono">{protoLabel(r)}</td>
            <td><span class="badge {gw?.vpn ? 'green' : gw?.enabled ? 'blue' : ''}">{wanName(r.wan)}</span></td>
            <td>{#if r.fallback === 'drop'}<span class="badge red">Kill switch</span>{:else}<span class="badge">Failover</span>{/if}</td>
            <td class="actions">
              {#if !readOnly()}
                <button class="btn ghost icon" title="Move up" disabled={i === 0} onclick={() => move(i, -1)}><Icon name="up" size={15} /></button>
                <button class="btn ghost icon" title="Move down" disabled={i === policies.length - 1} onclick={() => move(i, 1)}><Icon name="down" size={15} /></button>
                <button class="btn ghost icon" title="Edit" onclick={() => open(r, i)}><Icon name="edit" size={16} /></button>
                <button class="btn ghost icon" title="Delete" onclick={() => remove(i)}><Icon name="trash" size={16} /></button>
              {/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="8" class="empty">No policy routes configured. All outbound traffic uses the default <a href="#/routing/gateways">Gateways</a> policy.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if edit}
  <Modal title={edit.title} onclose={() => (edit = null)} wide>
    <div class="stack">
      <div class="grid2">
        <div class="field"><label for="pn">Name</label><input id="pn" class="input" placeholder="Guest VLAN via Cable" bind:value={edit.r.name} class:invalid={e('name')} /><span class="err">{e('name')}</span></div>
        <div class="field"><label for="pw">Target Gateway</label>
          <select id="pw" class="input" bind:value={edit.r.wan} class:invalid={e('wan')}>
            {#each gateways as g}<option value={g.id}>{g.name}{g.enabled ? '' : ' (disabled)'}</option>{/each}
          </select><span class="err">{e('wan')}</span>
        </div>
      </div>
      <div class="grid2">
        <div class="field"><label for="ps">Source (IPv4)</label><Endpoint id="ps" bind:value={edit.r.source} invalid={Boolean(e('source'))} /><span class="err">{e('source')}</span></div>
        <div class="field"><label for="pd">Destination (IPv4)</label><Endpoint id="pd" nets={false} bind:value={edit.r.destination} invalid={Boolean(e('destination'))} /><span class="err">{e('destination')}</span></div>
      </div>
      <div class="grid2">
        <div class="field"><label for="pp">Protocol</label>
          <select id="pp" class="input" bind:value={edit.r.protocol}>
            <option value="any">Any</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="tcp/udp">TCP / UDP</option>
            <option value="icmp">ICMP</option>
          </select>
        </div>
        {#if edit.r.protocol === 'tcp' || edit.r.protocol === 'udp' || edit.r.protocol === 'tcp/udp'}
          <div class="field"><label for="pdp">Destination port (optional)</label>
            <input id="pdp" class="input mono" list="pbr-port-aliases" placeholder="Any, 443, 8000-8100, or alias:name" bind:value={edit.r.dest_port} class:invalid={e('dest_port')} />
            <datalist id="pbr-port-aliases">{#each portAliases as a}<option value={'alias:' + a.name}>{a.name}</option>{/each}</datalist>
            <span class="err">{e('dest_port')}</span>
          </div>
        {/if}
      </div>
      <div class="field"><span class="label">If target gateway is down</span>
        <div class="seg" role="radiogroup" aria-label="Fallback behavior">
          <button role="radio" aria-checked={edit.r.fallback === 'default'} class:on={edit.r.fallback === 'default'} onclick={() => (edit!.r.fallback = 'default')}>Fail over to default routing</button>
          <button role="radio" aria-checked={edit.r.fallback === 'drop'} class:on={edit.r.fallback === 'drop'} onclick={() => (edit!.r.fallback = 'drop')}>Drop traffic (kill switch)</button>
        </div>
        <span class="hint">{edit.r.fallback === 'drop' ? 'Blocks matching outbound connections while the target gateway is offline so traffic never leaks to another line.' : 'Falls through to lower policy rules or the default multi-WAN policy when the target gateway is offline.'}</span>
      </div>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .info-gap { margin-bottom: 16px; }
  .hint { font-size: 12.5px; color: var(--dim); }
</style>
