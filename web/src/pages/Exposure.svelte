<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { get } from '../lib/api'
  import { protoLabel } from '../lib/format'
  import { toast } from '../lib/store.svelte'
  import type { Exposure } from '../lib/types'
  import Icon from '../components/Icon.svelte'

  let ex = $state<Exposure | null>(null)
  let loading = $state(true)
  async function load() {
    loading = true
    try { ex = await get<Exposure>('/v1/exposure') }
    catch (e) { toast('err', (e as Error).message) }
    finally { loading = false }
  }
  load()
  const wanListening = $derived(ex ? ex.listening.filter(l => l.from_wan).length : 0)
  const clean = $derived(ex && ex.forwards.length + ex.wan_rules.length === 0 && wanListening === 0)
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Internet Exposure</h1><p>Live audit of every port, rule, and service reachable from the internet.</p></div>
    <div class="actions"><button type="button" class="btn" disabled={loading} onclick={load}><Icon name="refresh" size={15} />Re-scan</button></div>
  </div>
  {#if loading}
    <div class="card"><div class="empty">Checking exposure…</div></div>
  {:else if ex}
    <section class="card audit-hero" class:clean class:warn={!clean}>
      <div class="hero-top">
        <span class="shield"><Icon name={clean ? 'check' : 'alert'} size={24} stroke={2.2} /></span>
        <div class="grow">
          <div class="hero-row">
            <h2>{clean ? 'Attack surface hardened' : 'Internet exposure detected'}</h2>
            <span class="badge {clean ? 'green' : 'amber'}">{clean ? 'Zero exposed services' : `${ex.forwards.length + ex.wan_rules.length + wanListening} exposed`}</span>
          </div>
          <p class="muted">{ex.summary} {clean ? 'Unsolicited inbound connections from the internet are blocked by default.' : 'Review each exposed entry below and remove anything no longer needed.'}</p>
        </div>
      </div>
      <div class="kpi-strip cols3 hero-kpis">
        <div class="kpi">
          <span class="kk">Port Forwards</span>
          <span class="kv">{ex.forwards.length}</span>
          <span class="ks">{ex.forwards.length ? 'Active port forwards' : 'None configured'}</span>
        </div>
        <div class="kpi">
          <span class="kk">WAN Allow Rules</span>
          <span class="kv">{ex.wan_rules.length}</span>
          <span class="ks">{ex.wan_rules.length ? 'Explicit WAN pass rules' : 'Default deny enforced'}</span>
        </div>
        <div class="kpi">
          <span class="kk">GateNova Services</span>
          <span class="kv" class:ok={wanListening === 0} class:warn={wanListening > 0}>{wanListening} reachable</span>
          <span class="ks">{ex.listening.length} local {ex.listening.length === 1 ? 'listener' : 'listeners'} audited</span>
        </div>
      </div>
    </section>

    <div class="section-title sp">Port forwards<a href="#/firewall/forward">Manage <Icon name="chevron" size={13} /></a></div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>Service</th><th>Port</th><th>Forwarded to</th><th>WAN</th><th>Allowed from</th></tr></thead>
        <tbody>{#each ex.forwards as f}<tr><td><b>{f.name}</b></td><td class="mono">{protoLabel[f.protocol.toLowerCase()] ?? f.protocol.toUpperCase()} {f.port}</td><td class="mono">{f.target}</td><td>{f.wan}</td><td>{f.source === 'any' ? 'Any' : f.source}</td></tr>
        {:else}<tr><td colspan="5" class="empty">None</td></tr>{/each}</tbody></table>
    </div>

    <div class="section-title sp">WAN allow rules<a href="#/firewall/rules">Manage <Icon name="chevron" size={13} /></a></div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>Rule</th><th>WAN</th><th>Protocol</th><th>Destination</th><th>Port</th></tr></thead>
        <tbody>{#each ex.wan_rules as r}<tr><td>{r.description || 'Untitled rule'}</td><td>{r.wan}</td><td>{protoLabel[r.protocol.toLowerCase()] ?? r.protocol.toUpperCase()}</td><td>{r.destination === 'self' ? 'GateNova' : r.destination}</td><td class="mono">{r.port || 'Any'}</td></tr>
        {:else}<tr><td colspan="5" class="empty">None</td></tr>{/each}</tbody></table>
    </div>

    <div class="section-title sp">GateNova services<a href="#/system/admin">Admin access <Icon name="chevron" size={13} /></a></div>
    <div class="card table-wrap">
      <table class="t tcards" use:labels><thead><tr><th>Service</th><th>Port</th><th>Listening on</th><th>Internet access</th></tr></thead>
        <tbody>{#each ex.listening as l}<tr><td>{l.service || 'Unknown'}</td><td class="mono">{protoLabel[l.proto.toLowerCase()] ?? l.proto.toUpperCase()} {l.port}</td><td class="mono">{l.addr}</td>
          <td>{#if l.from_wan}<span class="badge amber">Reachable</span>{:else}<span class="badge green">Blocked</span>{/if}</td></tr>
        {:else}<tr><td colspan="4" class="empty">None</td></tr>{/each}</tbody></table>
    </div>
  {:else}
    <div class="card"><div class="empty">Could not load internet exposure report.</div></div>
  {/if}
</div>

<style>
  .audit-hero { overflow: hidden; }
  .hero-top { display: flex; align-items: flex-start; gap: 16px; padding: 20px 22px; border-bottom: 1px solid var(--border); }
  .shield { width: 46px; height: 46px; border-radius: 13px; display: grid; place-items: center; flex: none; background: var(--green-soft); color: var(--green-text); }
  .audit-hero.warn .shield { background: var(--amber-soft); color: var(--amber-text); }
  .hero-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .hero-row h2 { margin: 0; font-size: 17px; font-weight: 650; }
  .hero-top p { margin: 4px 0 0; font-size: 13.5px; }
  .hero-kpis { margin-bottom: 0; border: 0; box-shadow: none; background: none; border-radius: 0; }
  .section-title { display: flex; align-items: center; }
  .section-title a { margin-left: auto; display: inline-flex; align-items: center; gap: 2px; text-transform: none; letter-spacing: 0; font-size: 13px; font-weight: 500; color: var(--accent-text); }
  .sp { margin-top: 26px; }
  @media (max-width: 640px) { .hero-top { padding: 14px; gap: 12px; } }
</style>
