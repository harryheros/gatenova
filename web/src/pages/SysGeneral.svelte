<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, readOnly } from '../lib/store.svelte'
  import { encryptedLabel } from '../lib/dns'
  import type { FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'
  import TimeZoneSelect from '../components/TimeZoneSelect.svelte'

  let s = $state(clone(app.rs!.candidate.system))
  // The DNS servers the router uses: the ISP's, or a list of its own. With
  // encrypted DNS on (Services › DNS) those servers take over, and a
  // list here is what the router goes back to when it is turned off.
  let own = $state(false)
  let servers = $state('')
  let errs = $state<FieldError[]>([])
  function load() {
    const d = app.rs!.candidate.dns
    s = clone(app.rs!.candidate.system)
    own = d.upstream === 'custom' || (d.upstream === 'encrypted' && d.servers.length > 0)
    servers = d.servers.join('\n')
  }
  load()
  $effect(() => { app.rev; untrack(load) })
  const encrypted = $derived(app.rs!.candidate.dns.upstream === 'encrypted')
  const isp = $derived(app.status?.dns.isp ?? [])
  const srvErr = $derived(errs.find(x => x.path === 'dns.servers' || x.path.startsWith('dns.servers['))?.message ?? '')
  const presets = [['Cloudflare', '1.1.1.1\n1.0.0.1\n2606:4700:4700::1111'], ['Google', '8.8.8.8\n8.8.4.4\n2001:4860:4860::8888'], ['Quad9', '9.9.9.9\n149.112.112.112\n2620:fe::fe']]

  async function save() {
    const x = clone(s)
    const list = own ? servers.split(/[\s,]+/).filter(Boolean) : []
    errs = await saveCandidate(c => {
      c.system = x
      c.dns.servers = list
      if (c.dns.upstream !== 'encrypted') c.dns.upstream = own ? 'custom' : 'auto'
    })
  }
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />General</h1><p>Hostname, time zone, upstream DNS, and performance.</p></div></div>
  <div class="card card-pad stack">
    <div class="grid3">
      <div class="field"><label for="h">Hostname</label><input id="h" class="input" bind:value={s.hostname} disabled={readOnly()} class:invalid={fieldErr(errs, 'system.hostname')} /><span class="err">{fieldErr(errs, 'system.hostname')}</span></div>
      <div class="field"><label for="d">Local domain</label><input id="d" class="input" bind:value={s.domain} disabled={readOnly()} class:invalid={fieldErr(errs, 'system.domain')} /><span class="hint">Devices are reachable as name.{s.domain}</span><span class="err">{fieldErr(errs, 'system.domain')}</span></div>
      <div class="field"><label for="tz">Time zone</label><TimeZoneSelect bind:value={s.timezone} disabled={readOnly()} invalid={!!fieldErr(errs, 'system.timezone')} /><span class="err">{fieldErr(errs, 'system.timezone')}</span></div>
    </div>

    <div class="section-title">DNS servers</div>
    <p class="hint lead">Upstream DNS servers used by GateNova and by LAN devices that use it for DNS (see DHCP Server).</p>
    {#if encrypted}
      <div class="callout"><Icon name="info" /><div>Encrypted DNS is enabled via <b>{encryptedLabel(app.rs!.candidate.dns)}</b>. The setting below applies if encrypted DNS is disabled under <a href="#/services/dns">Services › DNS</a>.</div></div>
    {/if}
    <div class="opts" role="radiogroup" aria-label="DNS servers">
      <label class="opt"><input type="radio" name="up" checked={!own} disabled={readOnly()} onchange={() => (own = false)} />
        <span><b>Automatic (from your ISP)</b>
          <span class="hint">{#if isp.length}Current: <span class="mono">{isp.join(', ')}</span>{:else}Learned when a WAN connects (DHCP or PPPoE).{/if}</span></span></label>
      <label class="opt"><input type="radio" name="up" checked={own} disabled={readOnly()} onchange={() => (own = true)} />
        <span><b>Custom servers</b><span class="hint">A public DNS provider such as Cloudflare, Google, or Quad9, or servers of your own.</span></span></label>
      {#if own}
        <div class="own stack">
          <div class="row wrap presets"><span class="hint">Presets</span>{#each presets as [nm, v]}<button class="btn sm" disabled={readOnly()} onclick={() => (servers = v)}>{nm}</button>{/each}</div>
          <div class="field"><label for="sv">DNS server addresses (one per line)</label><textarea id="sv" class="input mono" rows="4" bind:value={servers} disabled={readOnly()} class:invalid={srvErr} spellcheck="false"></textarea><span class="hint">IPv4 or IPv6 addresses.</span><span class="err">{srvErr}</span></div>
        </div>
      {/if}
    </div>
    <span class="hint">Queries are sent unencrypted. Enable encrypted DNS in <a href="#/services/dns">Services › DNS</a> to encrypt lookups.</span>

    <div class="section-title">Performance</div>
    <Toggle bind:checked={s.flow_offload} disabled={readOnly()} label="Flow offload (fast path for established connections)" />
    <span class="hint muted">Recommended. Disable only when troubleshooting unusual traffic or when per-packet accounting is required.</span>
    {#if !readOnly()}<div class="form-actions"><button class="btn primary" onclick={save}>Save</button></div>{/if}
  </div>
</div>

<style>
  .lead { margin: -6px 0 0; }
  .opts { display: flex; flex-direction: column; gap: 8px; }
  .opt { display: flex; align-items: flex-start; gap: 10px; cursor: pointer; }
  .opt input { margin-top: 3px; }
  .opt > span { display: flex; flex-direction: column; gap: 2px; }
  .own { margin-left: 26px; }
  .presets { align-items: center; }
  @media (max-width: 640px) { .own { margin-left: 0; } }
</style>
