<script lang="ts">
  import { labels } from '../lib/labels'
  import { untrack } from 'svelte'
  import { app, ask, readOnly, saveCandidate, clone, fieldErr } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { Device, StaticLease, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'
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

  const dirty = $derived(lan && (form.enabled !== lan.dhcp.enabled || form.start !== lan.dhcp.start || form.end !== lan.dhcp.end ||
    form.lease_hours !== lan.dhcp.lease_hours || dnsList.join(' ') !== lan.dhcp.dns.join(' ')))
  async function saveRange() {
    const i = li, dns = [...dnsList]
    errs = await saveCandidate(cf => { const d = cf.lans[i].dhcp; d.enabled = form.enabled; d.start = form.start; d.end = form.end; d.lease_hours = Number(form.lease_hours); d.dns = dns })
  }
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
  <div class="page-head"><div><h1>DHCP Server</h1><p>Assigns IP addresses and DNS settings to devices on each LAN.</p></div></div>
  {#if c.lans.length > 1}<Tabs tabs={c.lans.map(l => ({ id: l.id, label: l.name }))} bind:active={tab} />{/if}
  {#if lan}
    <div class="card card-pad stack">
      <Toggle bind:checked={form.enabled} disabled={readOnly()} label={`DHCP server on ${lan.name} (${lan.address})`} />
      <div class="grid3">
        <div class="field"><label for="s">Range start</label><input id="s" class="input mono" bind:value={form.start} disabled={!form.enabled || readOnly()} class:invalid={e('start')} /><span class="err">{e('start')}</span></div>
        <div class="field"><label for="en">Range end</label><input id="en" class="input mono" bind:value={form.end} disabled={!form.enabled || readOnly()} class:invalid={e('end')} /><span class="err">{e('end')}</span></div>
        <div class="field"><label for="h">Lease time (hours)</label><input id="h" class="input" type="number" min="1" max="720" bind:value={form.lease_hours} disabled={!form.enabled || readOnly()} class:invalid={e('lease_hours')} /><span class="err">{e('lease_hours')}</span></div>
      </div>

      <div class="dns" role="radiogroup" aria-label="DNS server for devices">
        <span class="label">DNS server for devices</span>
        <label class="opt"><input type="radio" name="dns" checked={!dnsOwn} disabled={!form.enabled || readOnly()} onchange={() => (dnsOwn = false)} />
          <span><span><b>GateNova</b> <span class="mono">({lan.address.split('/')[0]})</span></span>
            <span class="hint">Caches lookups, resolves local hostnames (name.{app.rs!.candidate.system.domain}), and uses Services › DNS settings.</span></span></label>
        <label class="opt"><input type="radio" name="dns" checked={dnsOwn} disabled={!form.enabled || readOnly()} onchange={() => (dnsOwn = true)} />
          <span><b>Custom servers</b>
            <span class="hint">Internal DNS servers or a public DNS provider.</span></span></label>
        {#if dnsOwn}
          <div class="field own"><label for="dn">DNS server addresses (one per line, up to 4; IPv4 or IPv6)</label>
            <textarea id="dn" class="input mono" rows="3" bind:value={dnsText} disabled={!form.enabled || readOnly()} placeholder={'10.0.0.53\n10.0.0.54'} class:invalid={e('dns')} spellcheck="false"></textarea>
            <span class="err">{e('dns')}</span>
            <span class="hint">Devices on {lan.name} query the custom servers directly, bypassing local hostnames, encrypted DNS, and DNS rebinding protection. When IPv6 is enabled, only IPv6 addresses listed above are advertised.</span>
          </div>
        {/if}
      </div>
      {#if !readOnly()}<div class="form-actions"><button class="btn primary" disabled={!dirty} onclick={saveRange}>Save</button></div>{/if}
    </div>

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
  @media (max-width: 640px) { .own { margin-left: 0; } }
</style>
