<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { onMount, untrack } from 'svelte'
  import { api, ApiError } from '../lib/api'
  import { countryName } from '../lib/countries'
  import { app, saveCandidate, clone, fieldErr, toast, readOnly } from '../lib/store.svelte'
  import type { Countries, CountryStatus, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  const empty = (): Countries => ({ enabled: false, mode: 'block', codes: [], outbound: false, update: false, mirror: '' })
  let cb = $state<Countries>(empty())
  let errs = $state<FieldError[]>([])
  let status = $state<CountryStatus | null>(null)
  let refreshing = $state(false)
  let query = $state('')

  // Reload only when the candidate is replaced wholesale, not on background polls.
  $effect(() => {
    app.rev
    untrack(() => { cb = { ...empty(), ...clone(app.rs!.candidate.firewall.countries ?? empty()) } })
  })

  async function load() {
    try {
      status = await api<CountryStatus>('GET', '/v1/firewall/countries')
    } catch { /* ignore */ }
  }
  // Load again as soon as new settings are in use.
  $effect(() => {
    JSON.stringify(app.rs?.running.firewall.countries)
    untrack(load)
  })
  onMount(() => {
    const t = setInterval(() => { if (!document.hidden) load() }, 15000)
    return () => clearInterval(t)
  })

  const byName = (a: string, b: string) => countryName(a).localeCompare(countryName(b))
  const available = $derived([...(status?.available ?? [])].sort(byName))
  const chosen = $derived([...cb.codes].sort(byName))
  const matches = $derived.by(() => {
    const q = query.trim().toLowerCase()
    if (!q) return []
    // The code itself first, then names that start with the words typed.
    const rank = (c: string) => {
      const n = countryName(c).toLowerCase()
      return c.toLowerCase() === q ? 0 : n.startsWith(q) ? 1 : n.includes(' ' + q) ? 2 : n.includes(q) ? 3 : 9
    }
    return available.filter(c => !cb.codes.includes(c) && rank(c) < 9).sort((a, b) => rank(a) - rank(b)).slice(0, 6)
  })
  const off = $derived(readOnly() || !cb.enabled)

  function add(code: string) {
    if (!cb.codes.includes(code)) cb.codes = [...cb.codes, code]
    query = ''
  }
  function onKey(e: KeyboardEvent) {
    if (e.key === 'Enter' && matches.length) {
      e.preventDefault()
      add(matches[0])
    }
  }

  async function save() {
    const next: Countries = { ...cb, codes: [...cb.codes], mirror: (cb.mirror ?? '').trim() }
    if (next.mode === 'allow') next.outbound = false
    errs = await saveCandidate(c => { c.firewall.countries = next }, 'Saved. Apply changes to use the new settings.')
  }

  async function refresh() {
    refreshing = true
    try {
      status = await api<CountryStatus>('POST', '/v1/firewall/countries/refresh')
      toast('ok', `Country lists: IPNova ${status.version ?? ''}, ${listDate(status.date)}`)
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'The country lists could not be updated')
    } finally {
      refreshing = false
    }
  }

  const fe = (prefix: string) => fieldErr(errs, prefix) || errs.find(x => x.path.startsWith(prefix))?.message || ''
  const listDate = (iso?: string) => iso ? new Date(iso).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' }) : ''
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Country Blocking</h1><p>Keeps connections from chosen countries out, by where their address blocks are registered.</p></div>
    {#if !readOnly() && app.rs?.running.firewall.countries?.enabled && app.rs.running.firewall.countries.update}
      <div class="actions">
        <button class="btn" onclick={refresh} disabled={refreshing}><Icon name="refresh" size={15} />{refreshing ? 'Checking…' : 'Check now'}</button>
      </div>
    {/if}
  </div>

  {#if status?.enabled}
    <div class="card kpi-strip cols3">
      <div class="kpi">
        <span class="kk">Listed ranges</span>
        <span class="kv mono">{(status.ipv4 + status.ipv6).toLocaleString()}</span>
        <span class="ks">{status.ipv4.toLocaleString()} IPv4 · {status.ipv6.toLocaleString()} IPv6</span>
      </div>
      <div class="kpi">
        <span class="kk">Blocked packets</span>
        <span class="kv mono">{status.blocked.toLocaleString()}</span>
      </div>
      <div class="kpi">
        <span class="kk">Lists</span>
        <span class="kv">IPNova {status.version ?? '—'}</span>
        {#if status.error}<span class="ks bad" title={status.error}>{status.error}</span>{:else}<span class="ks">{listDate(status.date)} · {status.online ? 'downloaded' : 'built in'}</span>{/if}
      </div>
    </div>
    {#if status.missing?.length}
      <div class="callout warn"><Icon name="alert" size={18} /><div>No lists for {status.missing.join(', ')}: nothing is blocked for {status.missing.length === 1 ? 'it' : 'them'}.</div></div>
    {/if}
  {/if}
  {#if status && !status.available.length}
    <div class="callout warn"><Icon name="alert" size={18} /><div>This GateNova build has no country lists.</div></div>
  {/if}
  {#if status?.inbound?.length === 0 && !(cb.mode === 'block' && cb.outbound)}
    <div class="callout"><Icon name="info" size={18} /><div>With the current settings nothing is open to the internet, so new connections from outside are blocked with or without country blocking.</div></div>
  {/if}

  <div class="card">
    <div class="card-pad stack">
      <div class="row-between">
        <div>
          <b>Country blocking</b>
          <div class="muted small">Only new connections are checked: replies to connections your devices make always get through.</div>
        </div>
        <Toggle bind:checked={cb.enabled} ariaLabel="Country blocking" disabled={readOnly()} />
      </div>

      <div class="grid2" role="radiogroup" aria-label="Mode">
        <label class="mode-card" class:on={cb.mode === 'block'} class:disabled={off}>
          <div class="row-between">
            <b>Block these countries</b>
            <input type="radio" name="country-mode" value="block" bind:group={cb.mode} disabled={off} />
          </div>
          <span class="muted small">Connections from them are dropped before port forwards, WireGuard and your rules.</span>
        </label>
        <label class="mode-card" class:on={cb.mode === 'allow'} class:disabled={off}>
          <div class="row-between">
            <b>Allow only these countries</b>
            <input type="radio" name="country-mode" value="allow" bind:group={cb.mode} disabled={off} />
          </div>
          <span class="muted small">Port forwards, WireGuard and anything else open to the internet answer only them.</span>
        </label>
      </div>

      <div class="field">
        <label for="country-add">Countries</label>
        {#if chosen.length}
          <div class="chips">
            {#each chosen as c (c)}
              <span class="chip"><span class="cc mono">{c}</span>{countryName(c)}<button type="button" aria-label="Remove {countryName(c)}" onclick={() => (cb.codes = cb.codes.filter(x => x !== c))} disabled={off}><Icon name="x" size={13} /></button></span>
            {/each}
          </div>
        {/if}
        <div class="picker">
          <input id="country-add" class="input" placeholder="Add a country" autocomplete="off" bind:value={query} onkeydown={onKey} disabled={off || !available.length} class:invalid={fe('firewall.countries.codes')} />
          {#if matches.length}
            <div class="matches" role="listbox" aria-label="Matching countries">
              {#each matches as m (m)}<button type="button" role="option" aria-selected="false" onclick={() => add(m)}><span class="cc mono">{m}</span>{countryName(m)}</button>{/each}
            </div>
          {/if}
        </div>
        <span class="err">{fe('firewall.countries.codes')}</span>
      </div>

      {#if cb.mode === 'block'}
        <div class="row-between">
          <div>
            <b>Block the way out too</b>
            <div class="muted small">Devices on your networks cannot connect to address blocks registered in these countries either. Some sites and apps may stop working.</div>
          </div>
          <Toggle bind:checked={cb.outbound} ariaLabel="Block the way out too" disabled={off} />
        </div>
      {/if}

      <div class="row-between">
        <div>
          <b>Keep the lists up to date</b>
          <div class="muted small">Checks once a day for newer lists. Off: the lists that came with this version of GateNova, renewed with each update.</div>
        </div>
        <Toggle bind:checked={cb.update} ariaLabel="Keep the lists up to date" disabled={off} />
      </div>
      {#if cb.update}
        <div class="field">
          <label for="country-mirror">Download from</label>
          <input id="country-mirror" class="input mono" placeholder="https://" bind:value={cb.mirror} disabled={off} class:invalid={fe('firewall.countries.mirror')} />
          <span class="err">{fe('firewall.countries.mirror')}</span>
          <span class="hint">Empty: jsDelivr, then GitHub. Or a copy of IPNova's data branch, for networks that cannot reach them.</span>
        </div>
      {/if}

      <div class="notes muted small">
        <p>A country here is where an address block is registered, not where a device is. Large cloud and CDN networks are registered where the company is.</p>
        <p>Country lists by IPNova, made alongside GateNova from the registries' own data and signed. Free for personal use; business use needs a license: <a href="https://novaod.com/licensing" target="_blank" rel="noopener noreferrer">novaod.com/licensing</a>.</p>
      </div>

      {#if !readOnly()}
        <div class="form-actions"><button class="btn primary" onclick={save}>Save</button></div>
      {/if}
    </div>
  </div>
</div>

<style>
  .callout { margin-bottom: 18px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .small { font-size: 12.5px; }
  .mode-card { display: flex; flex-direction: column; gap: 6px; padding: 14px 16px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--card-2); cursor: pointer; }
  .mode-card.on { border-color: var(--accent-line); background: var(--accent-soft); }
  .mode-card.disabled { opacity: .6; cursor: default; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
  .chip { display: inline-flex; align-items: center; gap: 7px; height: 30px; padding: 0 4px 0 6px; border: 1px solid var(--border); border-radius: 999px; background: var(--card-2); font-size: 13px; }
  .chip button { display: grid; place-items: center; width: 22px; height: 22px; border: 0; border-radius: 50%; background: none; color: var(--muted); cursor: pointer; }
  .chip button:hover:not(:disabled) { background: var(--border); color: var(--text); }
  .chip button:disabled { cursor: default; opacity: .5; }
  .cc { display: inline-grid; place-items: center; min-width: 26px; height: 20px; padding: 0 4px; border-radius: 5px; background: var(--card); color: var(--muted); font-size: 11px; font-weight: 600; letter-spacing: .02em; }
  .picker { position: relative; max-width: 360px; }
  .matches { position: absolute; z-index: 5; left: 0; right: 0; top: calc(100% + 4px); display: flex; flex-direction: column; padding: 4px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--card); box-shadow: var(--shadow-lg); }
  .matches button { display: flex; align-items: center; gap: 9px; padding: 7px 8px; border: 0; border-radius: 6px; background: none; color: var(--text); font: inherit; font-size: 13.5px; text-align: left; cursor: pointer; }
  .matches button:hover, .matches button:focus-visible { background: var(--card-2); }
  .notes { display: flex; flex-direction: column; gap: 4px; padding-top: 2px; }
  .notes p { margin: 0; }
  .notes a { color: var(--accent-text); }
</style>
