<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { app, saveCandidate, clone, fieldErr, uid, ask, readOnly, toast } from '../lib/store.svelte'
  import { get, post } from '../lib/api'
  import { duration } from '../lib/format'
  import type { FieldError, DDNS, DDNSStatus, DDNSProvider } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  const providers: { id: DDNSProvider; label: string; help: string }[] = [
    { id: 'cloudflare', label: 'Cloudflare', help: 'Create an API token with Zone › Zone › Read and Zone › DNS › Edit. Missing A records are created automatically.' },
    { id: 'duckdns', label: 'DuckDNS', help: 'Free hostnames under duckdns.org. Find your token on your DuckDNS account page.' },
    { id: 'dynv6', label: 'dynv6', help: 'Free hostnames under dynv6.net. Use the HTTP token from your zone.' },
    { id: 'noip', label: 'No-IP', help: 'Free and paid hostnames from No-IP. Enter your account username and password.' },
    { id: 'custom', label: 'Custom (update URL)', help: 'Any service with an HTTPS update URL. {hostname} and {ip} are substituted.' },
  ]
  const entries = $derived(app.rs!.candidate.ddns)
  const wans = $derived(app.rs!.candidate.wans.filter(w => w.enabled))
  let status = $state<DDNSStatus[]>([])
  $effect(() => {
    const load = () => get<DDNSStatus[]>('/v1/ddns').then(s => (status = s)).catch(() => {})
    load(); const t = setInterval(load, 15000); return () => clearInterval(t)
  })
  let edit = $state<{ d: DDNS; index: number; origHost: string } | null>(null)
  let errs = $state<FieldError[]>([])
  let busy = $state('')

  function isApplied(d: DDNS) { return app.rs!.running.ddns.some(x => x.id === d.id) }
  function stateOf(d: DDNS) {
    if (!d.enabled) return { cls: '', text: 'Off', detail: '' }
    if (!isApplied(d)) return { cls: 'amber', text: 'Not applied yet', detail: '' }
    const s = status.find(x => x.id === d.id)
    if (!s || !s.checked) return { cls: '', text: 'Waiting', detail: '' }
    if (s.error) return { cls: 'red', text: 'Failed', detail: s.error }
    return { cls: 'green', text: s.ip, detail: s.updated ? `Updated ${duration(Date.now() / 1000 - s.updated)} ago` : '' }
  }
  function open(d: DDNS | null, index: number) {
    errs = []
    const item: DDNS = clone(d ?? { id: uid('dd'), enabled: true, provider: 'cloudflare', hostname: '', wan: wans[0]?.id ?? '', username: '', token: '', url: '' })
    edit = { index, origHost: item.hostname, d: item }
  }
  async function save() {
    if (!edit) return
    const d = clone(edit.d), i = edit.index
    d.hostname = d.hostname.trim().toLowerCase()
    errs = await saveCandidate(c => { if (i < 0) c.ddns.push(d); else c.ddns[i] = d })
    if (!errs.length) edit = null
  }
  async function remove(i: number) {
    if (!(await ask('Delete dynamic DNS', `Stop updating ${entries[i].hostname}? The name keeps its last address.`, 'Delete'))) return
    await saveCandidate(c => { c.ddns.splice(i, 1) })
  }
  async function toggle(i: number, v: boolean) { await saveCandidate(c => { c.ddns[i].enabled = v }) }
  async function now(d: DDNS) {
    if (readOnly()) return
    busy = d.id
    try { status = await post<DDNSStatus[]>(`/v1/ddns/${d.id}/update`) }
    catch (err) { toast('err', (err as Error).message) }
    finally { busy = '' }
  }
  const e = (f: string) => edit ? fieldErr(errs, `ddns[${edit.index < 0 ? entries.length : edit.index}].${f}`) : ''
  const prov = (id: string) => providers.find(p => p.id === id)!
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Dynamic DNS</h1><p>Keep a hostname pointed at your WAN IPv4 address when your ISP changes it.</p></div>
    {#if !readOnly()}<div class="actions"><button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add hostname</button></div>{/if}
  </div>
  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th style="width:60px"></th><th>Hostname</th><th>Provider</th><th>WAN</th><th>Status</th><th></th></tr></thead>
      <tbody>
        {#each entries as d, i}
          {@const st = stateOf(d)}
          <tr class:off={!d.enabled}>
            <td><Toggle checked={d.enabled} ariaLabel={`Enable ${d.hostname}`} disabled={readOnly()} onchange={(v) => toggle(i, v)} /></td>
            <td class="mono"><b>{d.hostname}</b></td>
            <td>{prov(d.provider).label}</td>
            <td>{app.rs!.candidate.wans.find(w => w.id === d.wan)?.name ?? d.wan}</td>
            <td><span class="badge {st.cls}" class:mono={st.cls === 'green'}>{st.text}</span>{#if st.detail}<div class="muted small" class:bad={st.cls === 'red'}>{st.detail}</div>{/if}</td>
            <td class="actions">
              {#if !readOnly()}
                <button class="btn ghost icon" title="Update" disabled={busy === d.id || !d.enabled || !isApplied(d)} onclick={() => now(d)}><Icon name="refresh" size={16} /></button>
                <button class="btn ghost icon" title="Edit" onclick={() => open(d, i)}><Icon name="edit" size={16} /></button>
                <button class="btn ghost icon" title="Delete" onclick={() => remove(i)}><Icon name="trash" size={16} /></button>
              {/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="6" class="empty">No hostnames configured. Add one to reach GateNova and WireGuard by hostname.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="note muted"><Icon name="info" size={15} /> Checked every minute; updates are sent on IP change and once daily (IPv4 A records only).</p>
</div>

{#if edit}
  <Modal title={edit.index < 0 ? 'Add hostname' : `Edit ${edit.origHost}`} onclose={() => (edit = null)}>
    <div class="stack">
      <div class="field"><label for="pv">Provider</label>
        <select id="pv" class="input" bind:value={edit.d.provider}>{#each providers as p}<option value={p.id}>{p.label}</option>{/each}</select>
        <span class="hint">{prov(edit.d.provider).help}</span>
      </div>
      <div class="grid2">
        <div class="field"><label for="hn">Hostname</label><input id="hn" class="input mono" placeholder={edit.d.provider === 'duckdns' ? 'myhome.duckdns.org' : 'home.example.com'} bind:value={edit.d.hostname} class:invalid={e('hostname')} /><span class="err">{e('hostname')}</span></div>
        <div class="field"><label for="dw">WAN</label><select id="dw" class="input" bind:value={edit.d.wan}>{#each wans as w}<option value={w.id}>{w.name}</option>{/each}</select><span class="err">{e('wan')}</span></div>
      </div>
      {#if edit.d.provider === 'noip'}
        <div class="field"><label for="un">Username</label><input id="un" class="input" autocomplete="off" bind:value={edit.d.username} class:invalid={e('username')} /><span class="err">{e('username')}</span></div>
      {/if}
      {#if edit.d.provider === 'custom'}
        <div class="field"><label for="ul">Update URL</label><input id="ul" class="input mono" placeholder="https://dyn.example.net/update?host={'{hostname}'}&ip={'{ip}'}" bind:value={edit.d.url} class:invalid={e('url')} /><span class="err">{e('url')}</span></div>
      {:else}
        <div class="field"><label for="tk">{edit.d.provider === 'noip' ? 'Password' : 'Token'}</label><input id="tk" class="input mono" type="password" autocomplete="new-password" bind:value={edit.d.token} class:invalid={e('token')} /><span class="err">{e('token')}</span></div>
      {/if}
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .hint { font-size: 12.5px; color: var(--dim); }
  .small { font-size: 12px; margin-top: 4px; max-width: 420px; white-space: normal; }
  .note { display: flex; gap: 8px; align-items: flex-start; font-size: 13px; margin-top: 14px; }
  .note :global(svg) { flex: none; margin-top: 2px; }
</style>
