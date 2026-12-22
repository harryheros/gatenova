<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { app, readOnly, saveCandidate, clone, fieldErr, uid, ask } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import { protoLabel } from '../lib/format'
  import type { PortForward, Device, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  let devices = $state<Device[]>([])
  get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {})
  let edit = $state<{ f: PortForward; index: number; origName: string } | null>(null)
  let errs = $state<FieldError[]>([])

  const presets: { name: string; proto: PortForward['protocol']; ext: string; int?: string }[] = [
    { name: 'Web server', proto: 'tcp', ext: '443' },
    { name: 'Plex', proto: 'tcp', ext: '32400' },
    { name: 'Minecraft', proto: 'tcp', ext: '25565' },
    { name: 'WireGuard', proto: 'udp', ext: '51820' },
    { name: 'Remote Desktop', proto: 'tcp', ext: '3389' },
  ]

  function open(f: PortForward | null, index: number) {
    errs = []
    const item: PortForward = clone(f ?? { id: uid('pf'), name: '', enabled: true, wan: 'any', protocol: 'tcp', external_port: '', internal_ip: '', internal_port: '', source: 'any', reflection: true })
    edit = { f: item, index, origName: item.name }
  }
  function preset(p: (typeof presets)[number]) {
    if (!edit) return
    edit.f.name = p.name; edit.f.protocol = p.proto; edit.f.external_port = p.ext; edit.f.internal_port = p.int ?? ''
  }
  async function save() {
    if (!edit) return
    const f = clone(edit.f), idx = edit.index
    errs = await saveCandidate(cf => { if (idx < 0) cf.port_forwards.push(f); else cf.port_forwards[idx] = f })
    if (!errs.length) edit = null
  }
  async function remove(i: number) {
    if (!(await ask('Delete port forward', `Close "${c.port_forwards[i].name}" to the internet?`, 'Delete'))) return
    await saveCandidate(cf => { cf.port_forwards.splice(i, 1) })
  }
  async function toggle(i: number, v: boolean) { await saveCandidate(cf => { cf.port_forwards[i].enabled = v }, '') }
  const wanName = (id: string) => id === 'any' ? 'All WANs' : c.wans.find(w => w.id === id)?.name ?? id
  const devName = (ip: string) => devices.find(d => d.ip === ip)?.hostname
  const e = (f: string) => edit ? fieldErr(errs, `port_forwards[${edit.index < 0 ? c.port_forwards.length : edit.index}].${f}`) : ''
  const sorted = $derived(devices.filter(d => d.ip).sort((a, b) => ipNum(a.ip) - ipNum(b.ip)))
  function ipNum(ip: string) { return ip.split('.').reduce((n, x) => n * 256 + Number(x), 0) }
  const moreOpen = $derived(!!edit && (edit.f.wan !== 'any' || edit.f.source !== 'any' || !edit.f.reflection || !!e('source') || !!e('wan')))
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Port Forwards</h1><p>Forward external ports to internal devices. Matching firewall rules are created automatically.</p></div>
    {#if !readOnly()}<div class="actions"><button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add port forward</button></div>{/if}
  </div>

  {#if c.port_forwards.length === 0}
    <div class="card empty">
      <SectionIcon name="firewall" size={34} />
      <h4>No port forwards configured</h4>
      <p>Inbound traffic is blocked by default. Add a port forward only for services that need external access.</p>
      {#if !readOnly()}<button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add port forward</button>{/if}
    </div>
  {:else}
    <div class="card table-wrap">
      <table class="t tcards" use:labels>
        <thead><tr><th style="width:60px"></th><th>Service</th><th>External port</th><th></th><th>Forwarded to</th><th>Protocol</th><th>WAN</th><th>Loopback</th><th></th></tr></thead>
        <tbody>
          {#each c.port_forwards as f, i}
            <tr class:off={!f.enabled}>
              <td><Toggle checked={f.enabled} ariaLabel={`Enable ${f.name}`} disabled={readOnly()} onchange={(v) => toggle(i, v)} /></td>
              <td><div><b>{f.name}</b>{#if f.source !== 'any'}<div class="muted sm">Only from {f.source}</div>{/if}</div></td>
              <td class="mono">:{f.external_port}</td>
              <td class="arrow"><Icon name="forward" size={16} /></td>
              <td><div><span class="mono">{f.internal_ip}:{f.internal_port || f.external_port}</span>{#if devName(f.internal_ip)}<div class="muted sm">{devName(f.internal_ip)}</div>{/if}</div></td>
              <td>{protoLabel[f.protocol]}</td>
              <td>{wanName(f.wan)}</td>
              <td>{f.reflection ? 'On' : 'Off'}</td>
              <td class="actions">
                {#if !readOnly()}
                  <button class="btn ghost icon" title="Edit" onclick={() => open(f, i)}><Icon name="edit" size={16} /></button>
                  <button class="btn ghost icon" title="Delete" onclick={() => remove(i)}><Icon name="trash" size={16} /></button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

{#if edit}
  <Modal title={edit.index < 0 ? 'Add port forward' : `Edit ${edit.origName}`} onclose={() => (edit = null)} wide>
    <div class="stack">
      {#if edit.index < 0}
        <div class="chips">{#each presets as p}<button type="button" class="chip" onclick={() => preset(p)}>{p.name}</button>{/each}</div>
      {/if}
      <div class="grid2">
        <div class="field"><label for="n">Service name</label><input id="n" class="input" bind:value={edit.f.name} placeholder="e.g. NAS HTTPS" class:invalid={e('name')} /><span class="err">{e('name')}</span></div>
        <div class="field"><label for="dev">Device</label>
          <input id="dev" class="input mono" list="devs" bind:value={edit.f.internal_ip} placeholder="192.168.1.10" class:invalid={e('internal_ip')} />
          <datalist id="devs">{#each sorted as d}<option value={d.ip}>{d.hostname || d.mac}</option>{/each}</datalist>
          <span class="err">{e('internal_ip')}</span>
          {#if devName(edit.f.internal_ip)}<span class="hint">{devName(edit.f.internal_ip)}{devices.find(d => d.ip === edit!.f.internal_ip)?.static ? '' : ' · Tip: assign a fixed IP on the Devices page'}</span>{/if}
        </div>
      </div>
      <div class="grid3">
        <div class="field"><label for="pr">Protocol</label>
          <select id="pr" class="input" bind:value={edit.f.protocol}><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp/udp">TCP/UDP</option></select></div>
        <div class="field"><label for="ep">External port</label><input id="ep" class="input mono" bind:value={edit.f.external_port} placeholder="8443 or 27015-27030" class:invalid={e('external_port')} /><span class="err">{e('external_port')}</span></div>
        <div class="field"><label for="ip">Internal port</label><input id="ip" class="input mono" bind:value={edit.f.internal_port} placeholder="Same as external" class:invalid={e('internal_port')} /><span class="err">{e('internal_port')}</span></div>
      </div>
      <details open={moreOpen}>
        <summary>More options</summary>
        <div class="grid2 adv">
          <div class="field"><label for="w">WAN</label>
            <select id="w" class="input" bind:value={edit.f.wan}><option value="any">All WANs</option>{#each c.wans as w}<option value={w.id}>{w.name}</option>{/each}</select></div>
          <div class="field"><label for="s">Allow from</label><input id="s" class="input mono" bind:value={edit.f.source} placeholder="any" class:invalid={e('source')} /><span class="hint">"any", an IPv4 address, a subnet, or alias:name</span><span class="err">{e('source')}</span></div>
        </div>
        <div class="adv"><Toggle bind:checked={edit.f.reflection} label="NAT loopback: allow LAN devices to reach the service via the public IP" /></div>
      </details>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  @media (max-width: 640px) { .t td.arrow { display: none; } }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 6px; padding: 48px 20px; }
  .empty > :global(svg) { color: var(--green); }
  .empty p { margin: 0 0 12px; max-width: 420px; }
  .sm { font-size: 12px; }
  .arrow { color: var(--dim); width: 20px; padding: 0; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; }
  .chip { border: 1px solid var(--border-2); background: var(--field); color: var(--muted); border-radius: 999px; padding: 5px 12px; cursor: pointer; font-size: 13px; }
  .chip:hover { color: var(--text); border-color: var(--accent); }
  details summary { cursor: pointer; color: var(--muted); font-size: 13px; }
  .adv { margin-top: 12px; }
</style>
