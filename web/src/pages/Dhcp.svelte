<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { untrack } from 'svelte'
  import { app, ask, readOnly, saveCandidate, clone, fieldErr } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { Device, StaticLease, FieldError, DHCPOption, DHCPOptionType } from '../lib/types'
  import { presetOptions, fixedType, typeNames, typePlaceholder, optionName } from '../lib/dhcp'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Tabs from '../components/Tabs.svelte'

  const c = $derived(app.rs!.candidate)
  let tab = $state(app.rs!.candidate.lans[0].id)
  $effect(() => { if (c.lans.length && !c.lans.some(l => l.id === tab)) tab = c.lans[0].id })
  const li = $derived(c.lans.findIndex(l => l.id === tab))
  const lan = $derived(c.lans[li])
  let form = $state(clone(app.rs!.candidate.lans[0].dhcp))
  // Reload the form when the tab changes or the candidate is replaced, not on
  // every background refresh (that would wipe what is being typed).
  $effect(() => {
    const t = tab; app.rev
    untrack(() => { const l = app.rs!.candidate.lans.find(x => x.id === t); if (l) form = clone(l.dhcp) })
  })
  let errs = $state<FieldError[]>([])
  let devices = $state<Device[]>([])
  get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {})
  let edit = $state<{ s: StaticLease; index: number } | null>(null)
  // Which DNS server devices get: the router, or servers of the LAN's own.
  let dnsOwn = $state(false)
  let dnsText = $state('')
  $effect(() => { form; untrack(() => { dnsOwn = form.dns.length > 0; dnsText = form.dns.join('\n') }) })
  const dnsList = $derived(dnsOwn ? dnsText.split(/[\s,]+/).filter(Boolean) : [])

  // Who hands out addresses on this LAN: GateNova, another server through
  // GateNova (relay), or no one.
  type Mode = 'server' | 'relay' | 'off'
  const modeOf = (d: { enabled: boolean; mode?: string }): Mode => !d.enabled ? 'off' : d.mode === 'relay' ? 'relay' : 'server'
  const mode = $derived(modeOf(form))
  function setMode(m: Mode) {
    form.enabled = m !== 'off'
    if (m === 'relay') form.mode = 'relay'
    else if (m === 'server') delete form.mode
  }
  let relayText = $state('')
  $effect(() => { form; untrack(() => { relayText = (form.relay ?? []).join(', ') }) })
  const relayList = $derived(relayText.split(/[\s,]+/).filter(Boolean))
  // The router devices must be given: the LAN's virtual IP in a High Availability pair.
  const gateway = $derived(lan ? (c.ha?.enabled && c.ha.virtual_ips.find(v => v.interface === lan.id)?.address || lan.address).split('/')[0] : '')
  // The LAN's network, e.g. 192.168.1.0/24, which the server's scope must cover.
  const subnet = $derived.by(() => {
    if (!lan) return ''
    const [ip, bits] = lan.address.split('/'), n = Number(bits), size = 2 ** (32 - n)
    const v = ip.split('.').reduce((a, x) => a * 256 + Number(x), 0), net = v - (v % size)
    return [24, 16, 8, 0].map(s => Math.floor(net / 2 ** s) % 256).join('.') + '/' + n
  })

  const dirty = $derived(lan && (modeOf(form) !== modeOf(lan.dhcp) || form.start !== lan.dhcp.start || form.end !== lan.dhcp.end ||
    form.lease_hours !== lan.dhcp.lease_hours || dnsList.join(' ') !== lan.dhcp.dns.join(' ') ||
    (mode === 'relay' && relayList.join(' ') !== (lan.dhcp.relay ?? []).join(' '))))
  async function saveRange() {
    const i = li, dns = [...dnsList], m = mode, relay = [...relayList]
    errs = await saveCandidate(cf => {
      const d = cf.lans[i].dhcp
      d.enabled = m !== 'off'
      if (m === 'relay') { d.mode = 'relay'; d.relay = relay } else if (m === 'server') delete d.mode
      if (m !== 'relay') { d.start = form.start; d.end = form.end; d.lease_hours = Number(form.lease_hours); d.dns = dns }
    })
  }

  // Extra options, saved one at a time like static leases.
  let opt = $state<{ o: DHCPOption; index: number; preset: number } | null>(null)
  const optType = $derived(opt ? (opt.preset ? presetOptions.find(p => p.code === opt!.preset)!.type : fixedType(Number(opt.o.code)) ?? opt.o.type) : 'text')
  function addOption() {
    errs = []
    const used = (lan.dhcp.options ?? []).map(o => o.code)
    const first = presetOptions.find(p => !used.includes(p.code))
    opt = { o: { code: first?.code ?? 0, type: first?.type ?? 'text', value: '' }, index: -1, preset: first?.code ?? 0 }
  }
  // Picking "Other…" starts from an empty number; a number with a fixed
  // kind of value takes that kind.
  $effect(() => {
    if (!opt) return
    const pr = opt.preset
    untrack(() => { if (!pr && presetOptions.some(p => p.code === Number(opt!.o.code))) opt!.o.code = '' as unknown as number })
  })
  $effect(() => {
    if (!opt || opt.preset) return
    const f = fixedType(Number(opt.o.code))
    if (f && f !== untrack(() => opt!.o.type)) opt.o.type = f
  })
  function editOption(o: DHCPOption, j: number) {
    errs = []
    opt = { o: clone(o), index: j, preset: presetOptions.some(p => p.code === o.code) ? o.code : 0 }
  }
  async function saveOption() {
    if (!opt) return
    const o: DHCPOption = { code: opt.preset || Number(opt.o.code), type: optType as DHCPOptionType, value: opt.o.value.trim() }
    const idx = opt.index, i = li
    errs = await saveCandidate(cf => {
      const d = cf.lans[i].dhcp
      d.options = d.options ?? []
      if (idx < 0) d.options.push(o); else d.options[idx] = o
    })
    if (!errs.length) opt = null
  }
  async function removeOption(j: number) {
    if (readOnly()) return
    const o = lan.dhcp.options![j]
    if (!(await ask('Delete option', `Stop handing out ${optionName(o)}?`, 'Delete'))) return
    const i = li
    await saveCandidate(cf => { cf.lans[i].dhcp.options!.splice(j, 1); if (!cf.lans[i].dhcp.options!.length) delete cf.lans[i].dhcp.options })
  }
  const oe = (f: string) => opt ? fieldErr(errs, `lans[${li}].dhcp.options[${opt.index < 0 ? (lan.dhcp.options ?? []).length : opt.index}].${f}`) : ''
  async function saveLease() {
    if (!edit) return
    const s = clone(edit.s), idx = edit.index, i = li
    errs = await saveCandidate(cf => { const l = cf.lans[i].dhcp.static_leases; if (idx < 0) l.push(s); else l[idx] = s })
    if (!errs.length) edit = null
  }
  async function removeLease(j: number) {
    if (readOnly()) return
    const sl = lan.dhcp.static_leases[j]
    if (!(await ask('Delete static lease', `Remove the static lease for ${sl.name || sl.ip}?`, 'Delete'))) return
    const i = li
    await saveCandidate(cf => { cf.lans[i].dhcp.static_leases.splice(j, 1) })
  }
  const cleanHost = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '')
  const leases = $derived(devices.filter(d => !d.static && d.lan === tab && d.lease_end).sort((a, b) => ipNum(a.ip) - ipNum(b.ip)))
  function ipNum(ip: string) { return ip.split('.').reduce((n, x) => n * 256 + Number(x), 0) }
  const e = (f: string) => fieldErr(errs, `lans[${li}].dhcp.${f}`)
  const le = (f: string) => edit ? fieldErr(errs, `lans[${li}].dhcp.static_leases[${edit.index < 0 ? lan.dhcp.static_leases.length : edit.index}].${f}`) : ''
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />DHCP Server</h1><p>Assigns IP addresses and DNS settings to devices on each LAN.</p></div></div>
  {#if c.lans.length > 1}<Tabs tabs={c.lans.map(l => ({ id: l.id, label: l.name }))} bind:active={tab} />{/if}
  {#if lan}
    <div class="card card-pad stack">
      <div class="mode-row">
        <div class="mode-label"><b>{lan.name}</b> <span class="mono muted">{lan.address}</span></div>
        <div class="seg" role="radiogroup" aria-label={`DHCP on ${lan.name}`}>
          {#each [['server', 'Server'], ['relay', 'Relay'], ['off', 'Off']] as [m, l]}
            <button type="button" role="radio" aria-checked={mode === m} class:on={mode === m} disabled={readOnly()} onclick={() => setMode(m as Mode)}>{l}</button>
          {/each}
        </div>
      </div>

      {#if mode === 'server'}
        <div class="grid3">
          <div class="field"><label for="s">Range start</label><input id="s" class="input mono" bind:value={form.start} disabled={readOnly()} class:invalid={e('start')} /><span class="err">{e('start')}</span></div>
          <div class="field"><label for="en">Range end</label><input id="en" class="input mono" bind:value={form.end} disabled={readOnly()} class:invalid={e('end')} /><span class="err">{e('end')}</span></div>
          <div class="field"><label for="h">Lease time (hours)</label><input id="h" class="input" type="number" min="1" max="720" bind:value={form.lease_hours} disabled={readOnly()} class:invalid={e('lease_hours')} /><span class="err">{e('lease_hours')}</span></div>
        </div>

        <div class="dns" role="radiogroup" aria-label="DNS server for devices">
          <span class="label">DNS server for devices</span>
          <label class="opt"><input type="radio" name="dns" checked={!dnsOwn} disabled={readOnly()} onchange={() => (dnsOwn = false)} />
            <span><span><b>GateNova</b> <span class="mono">({lan.address.split('/')[0]})</span></span>
              <span class="hint">Caches lookups, resolves local hostnames (name.{app.rs!.candidate.system.domain}), and uses Services › DNS settings.</span></span></label>
          <label class="opt"><input type="radio" name="dns" checked={dnsOwn} disabled={readOnly()} onchange={() => (dnsOwn = true)} />
            <span><b>Custom servers</b>
              <span class="hint">Internal DNS servers or a public DNS provider.</span></span></label>
          {#if dnsOwn}
            <div class="field own"><label for="dn">DNS server addresses (one per line, up to 4; IPv4 or IPv6)</label>
              <textarea id="dn" class="input mono" rows="3" bind:value={dnsText} disabled={readOnly()} placeholder={'10.0.0.53\n10.0.0.54'} class:invalid={e('dns')} spellcheck="false"></textarea>
              <span class="err">{e('dns')}</span>
              <span class="hint">Devices on {lan.name} query the custom servers directly, bypassing local hostnames, encrypted DNS, and DNS rebinding protection. When IPv6 is enabled, only IPv6 addresses listed above are advertised.</span>
            </div>
          {/if}
        </div>
      {:else if mode === 'relay'}
        <div class="field"><label for="rl">DHCP server addresses (up to 4)</label>
          <input id="rl" class="input mono" bind:value={relayText} disabled={readOnly()} placeholder="10.0.0.5" class:invalid={e('relay')} spellcheck="false" />
          <span class="err">{e('relay')}</span>
          <span class="hint">Each server needs a scope for <span class="mono">{subnet}</span> with <span class="mono">{gateway}</span> as the router.</span>
        </div>
      {/if}
      {#if !readOnly()}<div class="form-actions"><button class="btn primary" disabled={!dirty} onclick={saveRange}>Save</button></div>{/if}
    </div>

    {#if modeOf(lan.dhcp) !== 'relay'}
    <div class="sec">
      <div class="section-title">Static leases</div>
      {#if !readOnly()}<button class="btn sm" onclick={() => { errs = []; edit = { s: { mac: '', ip: '', name: '' }, index: -1 } }}><Icon name="plus" size={15} />Add</button>{/if}
    </div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>Hostname</th><th>IP address</th><th>MAC address</th><th></th></tr></thead>
        <tbody>
          {#each [...lan.dhcp.static_leases.map((s, j) => ({ s, j }))].sort((a, b) => ipNum(a.s.ip) - ipNum(b.s.ip)) as { s, j }}
            <tr><td><b>{s.name || '—'}</b></td><td class="mono">{s.ip}</td><td class="mono">{s.mac}</td>
              <td class="actions">{#if !readOnly()}<button class="btn ghost icon" title="Edit" onclick={() => { errs = []; edit = { s: clone(s), index: j } }}><Icon name="edit" size={16} /></button>
                <button class="btn ghost icon" title="Delete" onclick={() => removeLease(j)}><Icon name="trash" size={16} /></button>{/if}</td></tr>
          {:else}<tr><td colspan="4" class="empty">No static leases configured. You can also reserve an address from the Devices page.</td></tr>{/each}
        </tbody></table>
    </div>

    {/if}

    {#if modeOf(lan.dhcp) !== 'relay'}
      <div class="sec">
        <div class="section-title">Options</div>
        {#if !readOnly()}<button class="btn sm" onclick={addOption}><Icon name="plus" size={15} />Add</button>{/if}
      </div>
      <div class="card table-wrap">
        <table class="t tcards" use:labels><thead><tr><th>Option</th><th>Value</th><th></th></tr></thead>
          <tbody>
            {#each lan.dhcp.options ?? [] as o, j}
              <tr><td><b>{optionName(o)}</b>{#if presetOptions.some(p => p.code === o.code)}<div class="muted sm">Option {o.code}</div>{/if}</td><td class="mono val">{o.value}</td>
                <td class="actions">{#if !readOnly()}<button class="btn ghost icon" title="Edit" onclick={() => editOption(o, j)}><Icon name="edit" size={16} /></button>
                  <button class="btn ghost icon" title="Delete" onclick={() => removeOption(j)}><Icon name="trash" size={16} /></button>{/if}</td></tr>
            {:else}<tr><td colspan="3" class="empty">No extra options. Devices get an address, the router, DNS and the domain.</td></tr>{/each}
          </tbody></table>
      </div>
    {/if}

    {#if modeOf(lan.dhcp) !== 'relay'}
    <div class="sec"><div class="section-title">Active leases</div></div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>Hostname</th><th>IP address</th><th>MAC address</th><th>Expires</th><th></th></tr></thead>
        <tbody>
          {#each leases as d}
            <tr><td>{d.hostname || '—'}</td><td class="mono">{d.ip}</td><td class="mono">{d.mac}</td><td>{d.lease_end ? new Date(d.lease_end * 1000).toLocaleString([], { hour: '2-digit', minute: '2-digit', month: 'short', day: 'numeric' }) : ''}</td>
              <td class="actions">{#if !readOnly()}<button class="btn sm" onclick={() => { errs = []; edit = { s: { mac: d.mac, ip: d.ip, name: cleanHost(d.hostname) }, index: -1 } }}><Icon name="pin" size={14} />Reserve</button>{/if}</td></tr>
          {:else}<tr><td colspan="5" class="empty">No active dynamic leases.</td></tr>{/each}
        </tbody></table>
    </div>
    {/if}
  {/if}
</div>

{#if edit}
  <Modal title={edit.index < 0 ? 'Add static lease' : 'Edit static lease'} onclose={() => (edit = null)}>
    <div class="stack">
      <div class="field"><label for="ln">Hostname</label><input id="ln" class="input" bind:value={edit.s.name} placeholder="nas" class:invalid={le('name')} /><span class="err">{le('name')}</span></div>
      <div class="grid2">
        <div class="field"><label for="lm">MAC address</label><input id="lm" class="input mono" bind:value={edit.s.mac} placeholder="aa:bb:cc:dd:ee:ff" class:invalid={le('mac')} /><span class="err">{le('mac')}</span></div>
        <div class="field"><label for="li">IP address</label><input id="li" class="input mono" bind:value={edit.s.ip} class:invalid={le('ip')} /><span class="err">{le('ip')}</span></div>
      </div>
    </div>
    {#snippet footer()}<button class="btn" onclick={() => (edit = null)}>Cancel</button><button class="btn primary" onclick={saveLease}>Save</button>{/snippet}
  </Modal>
{/if}

{#if opt}
  {@const preset = presetOptions.find(p => p.code === opt!.preset)}
  {@const used = (lan.dhcp.options ?? []).filter((_, j) => j !== opt!.index).map(o => o.code)}
  <Modal title={opt.index < 0 ? 'Add option' : 'Edit option'} onclose={() => (opt = null)}>
    <div class="stack">
      <div class="field"><label for="op">Option</label>
        <select id="op" class="input" bind:value={opt.preset} class:invalid={oe('code') && opt.preset}>
          {#each presetOptions as p}<option value={p.code} disabled={used.includes(p.code)}>{p.name} ({p.code})</option>{/each}
          <option value={0}>Other…</option>
        </select>
        {#if opt.preset}<span class="err">{oe('code')}</span>{/if}
      </div>
      {#if !opt.preset}
        <div class="grid2">
          <div class="field"><label for="oc">Option number</label><input id="oc" class="input" type="number" min="1" max="254" bind:value={opt.o.code} class:invalid={oe('code')} /><span class="err">{oe('code')}</span></div>
          <div class="field"><label for="ot">Value type</label>
            <select id="ot" class="input" bind:value={opt.o.type} disabled={!!fixedType(Number(opt.o.code))} class:invalid={oe('type')}>
              {#each ['ip', 'text', 'hex'] as t}<option value={t}>{typeNames[t as DHCPOptionType]}</option>{/each}
              {#if fixedType(Number(opt.o.code)) === 'domains'}<option value="domains">{typeNames.domains}</option>{/if}
            </select>
            <span class="err">{oe('type')}</span></div>
        </div>
      {/if}
      <div class="field"><label for="ov">{typeNames[optType as DHCPOptionType]}</label>
        <input id="ov" class="input mono" bind:value={opt.o.value} placeholder={preset?.placeholder ?? typePlaceholder[optType as DHCPOptionType]} class:invalid={oe('value')} spellcheck="false" />
        <span class="err">{oe('value')}</span>
        {#if optType === 'ip' || optType === 'domains'}<span class="hint">Separate several with commas.</span>{/if}
      </div>
    </div>
    {#snippet footer()}<button class="btn" onclick={() => (opt = null)}>Cancel</button><button class="btn primary" disabled={!opt!.o.value.trim()} onclick={saveOption}>Save</button>{/snippet}
  </Modal>
{/if}

<style>
  .sec { display: flex; align-items: center; justify-content: space-between; margin: 26px 0 10px; }
  .sec .section-title { margin: 0; }
  .dns { display: flex; flex-direction: column; gap: 8px; padding-top: 4px; border-top: 1px solid var(--border); }
  .dns .label { margin-top: 12px; }
  .opt { display: flex; align-items: flex-start; gap: 10px; cursor: pointer; }
  .opt input { margin-top: 3px; }
  .opt > span { display: flex; flex-direction: column; gap: 2px; }
  .hint { color: var(--muted); font-size: 12.5px; }
  .own { margin-left: 26px; }
  .mode-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .mode-label { display: flex; align-items: baseline; gap: 8px; min-width: 0; }
  .mode-label .mono { font-size: 13px; }
  .sm { font-size: 12px; }
  .val { word-break: break-all; }
  @media (max-width: 640px) { .own { margin-left: 0; } }
</style>
