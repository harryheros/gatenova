<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { labels } from '../lib/labels'
  import { app, saveCandidate, clone, fieldErr, readOnly } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import { roleOf } from '../lib/net'
  import type { FieldError, UPnPMapping } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  let form = $state(clone(app.rs!.candidate.upnp))
  $effect(() => { app.rev; untrack(() => { form = clone(app.rs!.candidate.upnp) }) })
  let errs = $state<FieldError[]>([])
  let maps = $state<UPnPMapping[]>([])
  $effect(() => {
    const load = () => get<UPnPMapping[]>('/v1/upnp').then(m => (maps = m)).catch(() => {})
    load(); const t = setInterval(load, 10000); return () => clearInterval(t)
  })
  async function save() {
    const f = clone(form)
    if (!f.wan) f.wan = c.wans.find(w => w.enabled)?.id ?? ''
    errs = await saveCandidate(cf => { cf.upnp = f })
  }
  const e = (p: string) => fieldErr(errs, 'upnp.' + p)
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />UPnP and NAT-PMP</h1><p>Allows game consoles, calls, and compatible apps to open ports automatically.</p></div>
  </div>
  <section class="card card-pad stack">
    <Toggle bind:checked={form.enabled} disabled={readOnly()} label="Allow devices to open ports automatically" />
    <div class="callout warn"><Icon name="alert" /><div>Any application on an allowed network can expose a device to the internet, including malware. Enable only on trusted networks when required (such as resolving Strict NAT). Active mappings appear below and in Internet Exposure.</div></div>
    {#if form.enabled}
      <div class="grid2">
        <div class="field"><label for="uw">WAN</label>
          <select id="uw" class="input" bind:value={form.wan} disabled={readOnly()}>{#each c.wans.filter(w => w.enabled) as w}<option value={w.id}>{w.name}</option>{/each}</select>
          <span class="hint">Ports open on this WAN only.</span><span class="err">{e('wan')}</span>
        </div>
        <div class="field"><span class="label">Allowed networks</span>
          <div class="nets">
            {#each c.lans as l}
              <label class="row" class:dis={l.role === 'guest'}><input type="checkbox" value={l.id} bind:group={form.lans} disabled={l.role === 'guest' || readOnly()} />{l.name}<span class="muted small">{roleOf(l.role).label}{l.role === 'guest' ? ' · not allowed' : ''}</span></label>
            {/each}
          </div>
          <span class="err">{e('lans') || errs.find(x => x.path.startsWith('upnp.lans['))?.message || ''}</span>
        </div>
      </div>
      <p class="muted small">Restricted to ports 1024 and above and to the requesting device. Mappings expire automatically when not renewed.</p>
    {/if}
    {#if !readOnly()}<div class="form-actions"><button class="btn primary" onclick={save}>Save</button></div>{/if}
  </section>

  {#if app.rs!.running.upnp.enabled}
    <div class="section-title sp">Active mappings</div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels>
        <thead><tr><th>Application</th><th>Protocol</th><th>Port</th><th>Device</th></tr></thead>
        <tbody>
          {#each maps as m}
            <tr><td>{m.description || 'Unnamed'}</td><td>{m.protocol}</td><td class="mono">{m.external_port}</td><td class="mono">{m.target}</td></tr>
          {:else}
            <tr><td colspan="4" class="empty">No active port mappings.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<style>
  .hint { font-size: 12.5px; color: var(--dim); }
  .small { font-size: 12.5px; margin: 0; }
  .nets { display: flex; flex-direction: column; gap: 8px; padding-top: 4px; }
  .nets .row { gap: 8px; }
  .dis { opacity: .5; }
  .sp { margin-top: 22px; }
</style>
