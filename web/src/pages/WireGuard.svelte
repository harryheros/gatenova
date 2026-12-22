<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { labels } from '../lib/labels'
  import { app, saveCandidate, clone, fieldErr, uid, ask, toast, readOnly } from '../lib/store.svelte'
  import { get, post } from '../lib/api'
  import { bytes, duration } from '../lib/format'
  import type { FieldError, WGPeer, WGStatus, WGKeys } from '../lib/types'
  import { nextFree, localNetworks, deviceConfig, qrPath } from '../lib/wg'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  const wg = $derived(c.wireguard)
  const running = $derived(app.rs!.running.wireguard)
  let live = $state<WGStatus | null>(null)
  $effect(() => {
    const load = () => { if (!document.hidden) get<WGStatus>('/v1/wireguard').then(s => (live = s)).catch(() => {}) }
    get<WGStatus>('/v1/wireguard').then(s => (live = s)).catch(() => {})
    const t = setInterval(load, 5000); return () => clearInterval(t)
  })

  let errs = $state<FieldError[]>([])
  let form = $state(clone(app.rs!.candidate.wireguard))
  let webUI = $state(app.rs!.candidate.management.allow_lans.includes('wg'))
  $effect(() => { app.rev; untrack(() => { const w = app.rs!.candidate.wireguard; form = clone(w); webUI = app.rs!.candidate.management.allow_lans.includes('wg') }) })

  // What devices dial: the configured name, else the active WAN's address.
  const wanIP = $derived(app.status?.wans.find(w => w.active)?.ipv4 || app.status?.wans.find(w => w.state === 'up')?.ipv4 || '')
  const endpoint = $derived(`${wg.endpoint || wanIP || '<your public address>'}:${wg.listen_port}`)

  async function keys(): Promise<WGKeys | null> {
    try { return await post<WGKeys>('/v1/wireguard/keys') } catch { toast('err', 'Could not create keys.'); return null }
  }
  async function turnOn() {
    const k = await keys(); if (!k) return
    errs = await saveCandidate(cf => {
      cf.wireguard.enabled = true
      if (!cf.wireguard.private_key) cf.wireguard.private_key = k.private_key
    }, 'WireGuard turned on. Apply when ready.')
  }
  async function turnOff() {
    if (!(await ask('Turn off WireGuard', 'Every device and site using the VPN is disconnected. Peers are kept for later.', 'Turn off'))) return
    errs = await saveCandidate(cf => {
      cf.wireguard.enabled = false
      cf.management.allow_lans = cf.management.allow_lans.filter(x => x !== 'wg')
      cf.policy_routes = (cf.policy_routes ?? []).filter(r => r.wan !== 'wg' && r.source !== 'wg-net' && r.destination !== 'wg-net')
    })
  }
  async function saveSettings() {
    const f = clone(form), ui = webUI
    errs = await saveCandidate(cf => {
      Object.assign(cf.wireguard, { listen_port: Number(f.listen_port), address: f.address, role: f.role, endpoint: f.endpoint.trim() })
      cf.management.allow_lans = cf.management.allow_lans.filter(x => x !== 'wg')
      if (ui) cf.management.allow_lans.push('wg')
    })
  }

  function stateOf(p: WGPeer) {
    if (!p.enabled) return { cls: '', text: 'Off' }
    if (!running.enabled || !running.peers.some(r => r.public_key === p.public_key)) return { cls: 'amber', text: 'Not applied yet' }
    const s = live?.peers.find(x => x.public_key === p.public_key)
    if (!s || !s.handshake) return { cls: '', text: 'Never connected' }
    const ago = Date.now() / 1000 - s.handshake
    return ago < 180 ? { cls: 'green', text: 'Connected' } : { cls: '', text: `Seen ${duration(ago)} ago` }
  }
  const traffic = (p: WGPeer) => { const s = live?.peers.find(x => x.public_key === p.public_key); return s ? `↓ ${bytes(s.tx)} · ↑ ${bytes(s.rx)}` : '—' }

  // --- devices ---
  let dev = $state<{ p: WGPeer; index: number; title: string } | null>(null)
  let issued = $state<{ name: string; text: string } | null>(null)
  function addDevice() {
    errs = []
    dev = { index: -1, title: 'Add device', p: { id: uid('p'), name: '', enabled: true, kind: 'device', public_key: '', preshared_key: '', address: nextFree(wg.address, wg.peers), networks: [], endpoint: '', keepalive: 0, full_tunnel: true } }
  }
  async function saveDevice(reissue = false) {
    if (!dev) return
    const p = clone(dev.p), idx = dev.index
    let k: WGKeys | null = null
    if (idx < 0 || reissue) { k = await keys(); if (!k) return; p.public_key = k.public_key; p.preshared_key = k.preshared_key }
    errs = await saveCandidate(cf => { if (idx < 0) cf.wireguard.peers.push(p); else cf.wireguard.peers[idx] = p })
    if (errs.length) return
    dev = null
    if (k) issued = { name: p.name, text: deviceConfig(app.rs!.candidate, p, k.private_key, endpoint) }
  }
  async function reissue(i: number) {
    if (!(await ask('New QR code', `${wg.peers[i].name} gets new keys. The old configuration on the device stops working.`, 'Create new keys', false))) return
    dev = { index: i, title: `Edit ${wg.peers[i].name}`, p: clone(wg.peers[i]) }
    await saveDevice(true)
  }

  // --- sites ---
  let site = $state<{ p: WGPeer; index: number; title: string; nets: string } | null>(null)
  function addSite() {
    errs = []
    site = { index: -1, title: 'Add site', nets: '', p: { id: uid('p'), name: '', enabled: true, kind: 'site', public_key: '', preshared_key: '', address: '', networks: [], endpoint: '', keepalive: 25, full_tunnel: false } }
  }
  async function saveSite() {
    if (!site) return
    const p = clone(site.p), idx = site.index
    p.networks = site.nets.split(/[\s,]+/).map(s => s.trim()).filter(Boolean)
    p.keepalive = Number(p.keepalive) || 0
    errs = await saveCandidate(cf => { if (idx < 0) cf.wireguard.peers.push(p); else cf.wireguard.peers[idx] = p })
    if (!errs.length) site = null
  }

  function edit(i: number) {
    errs = []
    const p = clone(wg.peers[i])
    if (p.kind === 'site') site = { index: i, title: `Edit ${p.name}`, p, nets: p.networks.join(', ') }
    else dev = { index: i, title: `Edit ${p.name}`, p }
  }
  async function remove(i: number) {
    if (!(await ask('Delete peer', `Delete ${wg.peers[i].name}? It can no longer connect.`, 'Delete'))) return
    await saveCandidate(cf => { cf.wireguard.peers.splice(i, 1) })
  }
  async function toggle(i: number, v: boolean) { await saveCandidate(cf => { cf.wireguard.peers[i].enabled = v }) }

  function copy(t: string) { navigator.clipboard?.writeText(t).then(() => toast('ok', 'Copied')).catch(() => {}) }
  function download(name: string, text: string) {
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    a.download = (name.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-|-$/g, '') || 'wireguard').slice(0, 15) + '.conf'
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  }
  const pi = (i: number) => (i < 0 ? wg.peers.length : i)
  const e = (f: string) => fieldErr(errs, 'wireguard.' + f)
  const qr = $derived(issued ? qrPath(issued.text) : null)
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />WireGuard VPN</h1><p>Reach your network from anywhere, or link another office's network to this one.</p></div>
    {#if wg.enabled}
      <div class="actions">
        <button class="btn" disabled={readOnly()} onclick={addSite}><Icon name="routing" size={16} />Add site</button>
        <button class="btn primary" disabled={readOnly()} onclick={addDevice}><Icon name="plus" size={16} />Add device</button>
      </div>
    {/if}
  </div>

  {#if !wg.enabled}
    <div class="card off">
      <span class="big"><SectionIcon name="key" size={28} /></span>
      <h3>WireGuard is off</h3>
      <p class="muted">Turn it on to connect phones and laptops to your network over the internet, encrypted. Each device gets a QR code to scan with the WireGuard app.</p>
      <button class="btn primary" disabled={readOnly()} onclick={turnOn}>Turn on WireGuard</button>
      {#if wg.peers.length}<p class="muted small">{wg.peers.length} saved {wg.peers.length === 1 ? 'peer' : 'peers'} come back when you turn it on.</p>{/if}
    </div>
  {:else}
    <div class="grid">
      <section class="card card-pad stack">
        <div class="section-title">Settings</div>
        <div class="grid2">
          <div class="field"><label for="wp">Port (UDP)</label><input id="wp" class="input mono" type="number" min="1" max="65535" bind:value={form.listen_port} disabled={readOnly()} class:invalid={e('listen_port')} /><span class="err">{e('listen_port')}</span></div>
          <div class="field"><label for="wa">Tunnel address</label><input id="wa" class="input mono" bind:value={form.address} disabled={readOnly()} class:invalid={e('address')} /><span class="err">{e('address')}</span></div>
        </div>
        <div class="field"><label for="we">Public endpoint</label><input id="we" class="input mono" placeholder={wanIP || 'vpn.example.com'} bind:value={form.endpoint} disabled={readOnly()} class:invalid={e('endpoint')} />
          <span class="hint">A hostname that points to your WAN address (see <a href="#/services/ddns">Dynamic DNS</a>), or a static WAN IP address. Leave empty to use the current WAN address{wanIP ? ` (${wanIP})` : ''}.</span><span class="err">{e('endpoint')}</span></div>
        <div class="field"><span class="label">What VPN users can reach</span>
          <div class="seg" role="radiogroup" aria-label="Access">
            <button role="radio" aria-checked={form.role === 'trusted'} class:on={form.role === 'trusted'} disabled={readOnly()} onclick={() => (form.role = 'trusted')}>Everything (trusted)</button>
            <button role="radio" aria-checked={form.role === 'custom'} class:on={form.role === 'custom'} disabled={readOnly()} onclick={() => (form.role = 'custom')}>Only what rules allow</button>
          </div>
          <span class="hint">{form.role === 'trusted' ? 'Like a trusted LAN: the internet, GateNova, and your networks, except guest networks.' : 'Add rules on the WireGuard tab of Firewall › Rules.'}</span>
        </div>
        <Toggle bind:checked={webUI} label="Allow the web interface over the VPN" disabled={readOnly()} />
        <div class="form-actions">
          <button class="btn ghost left-btn" disabled={readOnly()} onclick={turnOff}>Turn off</button>
          <button class="btn primary" disabled={readOnly()} onclick={saveSettings}>Save</button>
        </div>
      </section>
      <section class="card card-pad stack">
        <div class="section-title">GateNova</div>
        <div class="kv"><span class="muted">Public key</span>{#if wg.public_key}<button class="cp mono" title="Copy" onclick={() => copy(wg.public_key)}>{wg.public_key}<Icon name="copy" size={14} /></button>{:else}<span class="muted">Generated on apply</span>{/if}</div>
        <div class="kv"><span class="muted">Endpoint</span><span class="mono">{endpoint}</span></div>
        <div class="kv"><span class="muted">Local networks</span><span class="mono">{localNetworks(c).join(', ')}</span></div>
        <div class="callout"><Icon name="info" /><div>For phones and laptops, click <b>Add device</b> and scan the QR code with the WireGuard app. To link another site, click <b>Add site</b> and share the details above.</div></div>
      </section>
    </div>

    <div class="section-title sp">Peers</div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels>
        <thead><tr><th style="width:60px"></th><th>Name</th><th>Tunnel</th><th>Status</th><th>Traffic</th><th></th></tr></thead>
        <tbody>
          {#each wg.peers as p, i}
            {@const st = stateOf(p)}
            <tr class:off={!p.enabled}>
              <td><Toggle checked={p.enabled} ariaLabel={`Enable ${p.name}`} disabled={readOnly()} onchange={(v) => toggle(i, v)} /></td>
              <td><b>{p.name}</b> <span class="badge">{p.kind === 'site' ? 'Site' : 'Device'}</span></td>
              <td class="mono">{[p.address, ...p.networks].filter(Boolean).join(', ')}</td>
              <td><span class="badge {st.cls}">{st.text}</span></td>
              <td class="nowrap">{traffic(p)}</td>
              <td class="actions">
                {#if p.kind === 'device'}<button class="btn ghost icon" title="New QR code" disabled={readOnly()} onclick={() => reissue(i)}><Icon name="refresh" size={16} /></button>{/if}
                <button class="btn ghost icon" title="Edit" disabled={readOnly()} onclick={() => edit(i)}><Icon name="edit" size={16} /></button>
                <button class="btn ghost icon" title="Delete" disabled={readOnly()} onclick={() => remove(i)}><Icon name="trash" size={16} /></button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="6" class="empty">No peers configured. Add a device or site to get started.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

{#if dev}
  <Modal title={dev.title} onclose={() => (dev = null)}>
    <div class="stack">
      <div class="grid2">
        <div class="field"><label for="dn">Name</label><input id="dn" class="input" placeholder="Alex's phone" bind:value={dev.p.name} class:invalid={e(`peers[${pi(dev.index)}].name`)} /><span class="err">{e(`peers[${pi(dev.index)}].name`)}</span></div>
        <div class="field"><label for="da">Tunnel address</label><input id="da" class="input mono" bind:value={dev.p.address} class:invalid={e(`peers[${pi(dev.index)}].address`)} /><span class="err">{e(`peers[${pi(dev.index)}].address`)}</span></div>
      </div>
      <div class="field"><span class="label">Send through the VPN</span>
        <div class="seg" role="radiogroup" aria-label="Traffic">
          <button role="radio" aria-checked={dev.p.full_tunnel} class:on={dev.p.full_tunnel} onclick={() => (dev!.p.full_tunnel = true)}>All traffic</button>
          <button role="radio" aria-checked={!dev.p.full_tunnel} class:on={!dev.p.full_tunnel} onclick={() => (dev!.p.full_tunnel = false)}>Only my networks</button>
        </div>
        <span class="hint">{dev.p.full_tunnel ? 'Safer on public Wi-Fi: all traffic goes through the VPN.' : 'Only traffic for your networks uses the VPN; the rest goes out directly.'}{dev.index >= 0 ? ' Changing this requires a new QR code.' : ''}</span>
      </div>
      {#if dev.index < 0}<div class="callout"><Icon name="info" /><div>After saving, a QR code is generated for this device. It is shown only once; the device's private key is not stored.</div></div>{/if}
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (dev = null)}>Cancel</button>
      <button class="btn primary" onclick={() => saveDevice()}>{dev!.index < 0 ? 'Create' : 'Save'}</button>
    {/snippet}
  </Modal>
{/if}

{#if site}
  {@const s = site}
  <Modal title={s.title} wide onclose={() => (site = null)}>
    <div class="stack">
      <div class="grid2">
        <div class="field"><label for="sn">Name</label><input id="sn" class="input" placeholder="Office" bind:value={s.p.name} class:invalid={e(`peers[${pi(s.index)}].name`)} /><span class="err">{e(`peers[${pi(s.index)}].name`)}</span></div>
        <div class="field"><label for="sk">Remote public key</label><input id="sk" class="input mono" bind:value={s.p.public_key} class:invalid={e(`peers[${pi(s.index)}].public_key`)} /><span class="err">{e(`peers[${pi(s.index)}].public_key`)}</span></div>
      </div>
      <div class="field"><label for="snet">Remote networks</label><input id="snet" class="input mono" placeholder="172.16.10.0/24" bind:value={s.nets} class:invalid={e(`peers[${pi(s.index)}].networks`) || errs.some(x => x.path.startsWith(`wireguard.peers[${pi(s.index)}].networks[`))} />
        <span class="hint">Separate several with commas. They must not overlap your own networks.</span>
        <span class="err">{e(`peers[${pi(s.index)}].networks`) || errs.find(x => x.path.startsWith(`wireguard.peers[${pi(s.index)}].networks[`))?.message || ''}</span></div>
      <div class="grid2">
        <div class="field"><label for="se">Remote endpoint (optional)</label><input id="se" class="input mono" placeholder="office.example.com:51820" bind:value={s.p.endpoint} class:invalid={e(`peers[${pi(s.index)}].endpoint`)} />
          <span class="hint">Fill in if GateNova connects to the remote site; leave empty if the remote site connects to GateNova.</span><span class="err">{e(`peers[${pi(s.index)}].endpoint`)}</span></div>
        <div class="field"><label for="sa">Remote tunnel address (optional)</label><input id="sa" class="input mono" placeholder={nextFree(wg.address, wg.peers)} bind:value={s.p.address} class:invalid={e(`peers[${pi(s.index)}].address`)} /><span class="err">{e(`peers[${pi(s.index)}].address`)}</span></div>
      </div>
      <div class="grid2">
        <div class="field"><label for="sp">Preshared key (optional)</label><input id="sp" class="input mono" bind:value={s.p.preshared_key} class:invalid={e(`peers[${pi(s.index)}].preshared_key`)} /><span class="err">{e(`peers[${pi(s.index)}].preshared_key`)}</span></div>
        <div class="field"><label for="ska">Keepalive (seconds)</label><input id="ska" class="input mono" type="number" min="0" max="3600" bind:value={s.p.keepalive} class:invalid={e(`peers[${pi(s.index)}].keepalive`)} /><span class="err">{e(`peers[${pi(s.index)}].keepalive`)}</span></div>
      </div>
      <div class="callout"><Icon name="info" /><div><b>For the remote site:</b> public key <span class="mono brk">{wg.public_key}</span>, endpoint <span class="mono">{endpoint}</span>, networks <span class="mono">{localNetworks(c).join(', ')}</span>.</div></div>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (site = null)}>Cancel</button>
      <button class="btn primary" onclick={saveSite}>Save</button>
    {/snippet}
  </Modal>
{/if}

{#if issued && qr}
  <Modal title={`Connect ${issued.name}`} onclose={() => (issued = null)}>
    <div class="issue">
      <div class="qr"><svg viewBox={`-2 -2 ${qr.size + 4} ${qr.size + 4}`} role="img" aria-label="QR code with the WireGuard configuration"><rect x="-2" y="-2" width={qr.size + 4} height={qr.size + 4} fill="#fff" /><path d={qr.d} fill="#000" /></svg></div>
      <ol class="muted">
        <li>Install the WireGuard app on the device.</li>
        <li>Add a tunnel and scan this code, or import the file.</li>
        <li>Apply the pending change here, then switch the tunnel on.</li>
      </ol>
      <div class="callout warn"><Icon name="alert" /><div>This code contains the device's private key and is shown only once. Don't share it.</div></div>
      <pre class="out">{issued.text}</pre>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => download(issued!.name, issued!.text)}><Icon name="download" size={16} />Download .conf</button>
      <button class="btn primary" onclick={() => (issued = null)}>Done</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .off { padding: 40px 24px; text-align: center; display: flex; flex-direction: column; align-items: center; gap: 10px; }
  .off h3 { margin: 6px 0 0; font-size: 17px; }
  .off p { margin: 0; max-width: 520px; }
  .big { width: 56px; height: 56px; border-radius: 16px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); }
  .small { font-size: 12.5px; }
  .grid { display: grid; grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr); gap: 18px; align-items: start; }
  .left-btn { margin-right: auto; }
  .sp { margin-top: 22px; }
  .hint { font-size: 12.5px; color: var(--dim); }
  .kv { display: grid; grid-template-columns: 130px minmax(0, 1fr); gap: 12px; font-size: 13.5px; align-items: baseline; }
  .kv .mono, .brk { overflow-wrap: anywhere; }
  .cp { background: none; border: 0; color: inherit; padding: 0; cursor: copy; text-align: left; display: inline-flex; gap: 6px; align-items: center; overflow-wrap: anywhere; }
  .cp :global(svg) { color: var(--dim); flex: none; }
  .issue { display: flex; flex-direction: column; gap: 14px; align-items: stretch; }
  .qr { align-self: center; width: min(260px, 70vw); padding: 8px; background: #fff; border-radius: 12px; border: 1px solid var(--border); }
  .qr svg { display: block; width: 100%; height: auto; shape-rendering: crispEdges; }
  ol { margin: 0; padding-left: 20px; font-size: 13.5px; display: flex; flex-direction: column; gap: 4px; }
  pre.out { max-height: 180px; font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
  @media (max-width: 1000px) { .grid { grid-template-columns: minmax(0, 1fr); } }
  @media (max-width: 640px) { .kv { grid-template-columns: minmax(0, 1fr); gap: 2px; } }
</style>
