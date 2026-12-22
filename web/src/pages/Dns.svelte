<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { labels } from '../lib/labels'
  import { app, readOnly, saveCandidate, clone, fieldErr, toast, refreshStatus } from '../lib/store.svelte'
  import { post } from '../lib/api'
  import { providers, protoName, needsLookup, encryptedLabel } from '../lib/dns'
  import { since } from '../lib/format'
  import type { FieldError, DNSConfig, DNSFilter, EncryptedServer } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  const defFilter = (): DNSFilter => ({ enabled: false, malware: true, ads: false, custom_lists: [], blocked_domains: [], allowed_domains: [] })
  const withFilter = (d: DNSConfig) => ({ ...d, filter: { ...defFilter(), ...(d.filter ?? {}) } })

  let dns = $state(withFilter(clone(app.rs!.candidate.dns)))
  let encServers = $state(app.rs!.candidate.dns.encrypted.servers.join('\n'))
  let customLists = $state((app.rs!.candidate.dns.filter?.custom_lists ?? []).join('\n'))
  let blockedDoms = $state((app.rs!.candidate.dns.filter?.blocked_domains ?? []).join('\n'))
  let allowedDoms = $state((app.rs!.candidate.dns.filter?.allowed_domains ?? []).join('\n'))
  let refreshing = $state(false)
  let errs = $state<FieldError[]>([])
  $effect(() => {
    app.rev
    untrack(() => {
      dns = withFilter(clone(app.rs!.candidate.dns))
      encServers = dns.encrypted.servers.join('\n')
      customLists = dns.filter.custom_lists.join('\n')
      blockedDoms = dns.filter.blocked_domains.join('\n')
      allowedDoms = dns.filter.allowed_domains.join('\n')
    })
  })
  const isp = $derived(app.status?.dns.isp ?? [])
  const encOn = $derived(dns.upstream === 'encrypted')
  function setEncrypted(on: boolean) {
    dns.upstream = on ? 'encrypted' : dns.servers.length ? 'custom' : 'auto'
  }
  const live = $derived(app.status?.dns.encrypted)
  const filterLive = $derived(app.status?.dns.filter)
  const preset = $derived(providers.find(p => p.id === dns.encrypted.provider))
  const lookups = $derived(!preset && encServers.split(/\n/).some(needsLookup))

  const splitLines = (s: string) => s.split(/[\n,]+/).map(x => x.trim()).filter(Boolean)
  async function save() {
    const d = clone(dns)
    d.encrypted.servers = encServers.split(/\n/).map(s => s.trim()).filter(Boolean)
    if (d.encrypted.provider !== 'dnsnova' && d.encrypted.provider !== 'custom') d.encrypted.servers = []
    d.filter.custom_lists = customLists.split(/\n/).map(s => s.trim()).filter(Boolean)
    d.filter.blocked_domains = splitLines(blockedDoms)
    d.filter.allowed_domains = splitLines(allowedDoms)
    d.hosts = d.hosts.filter(h => h.name || h.ip)
    errs = await saveCandidate(c => { c.dns = d })
  }
  async function refreshLists() {
    refreshing = true
    try {
      await post('/v1/dns/filter/refresh')
      await refreshStatus()
      toast('ok', 'DNS blocklists refreshed.')
    } catch (err) { toast('err', (err as Error).message) }
    finally { refreshing = false }
  }
  const e = (p: string) => fieldErr(errs, p)
  const encErr = $derived(e('dns.encrypted.servers') || errs.find(x => x.path.startsWith('dns.encrypted.servers['))?.message || '')
  const listErr = $derived(e('dns.filter.custom_lists') || errs.find(x => x.path.startsWith('dns.filter.custom_lists['))?.message || '')
  const blockErr = $derived(e('dns.filter.blocked_domains') || errs.find(x => x.path.startsWith('dns.filter.blocked_domains['))?.message || '')
  const allowErr = $derived(e('dns.filter.allowed_domains') || errs.find(x => x.path.startsWith('dns.filter.allowed_domains['))?.message || '')
  const choices = [
    ...providers.map(p => ({ id: p.id, name: p.name, sub: p.addrs[0] })),
    { id: 'dnsnova', name: 'Your DNSNova', sub: 'Your own server' },
    { id: 'custom', name: 'Custom', sub: 'Any TLS or HTTPS server' },
  ] as const
  function pick(id: DNSConfig['encrypted']['provider']) {
    if (dns.encrypted.provider === id) return
    dns.encrypted.provider = id
    encServers = ''
  }

  const stateBadge = { ok: ['green', 'Encrypted'], fallback: ['amber', 'Unencrypted fallback'], down: ['red', 'Not answering'], starting: ['blue', 'Starting'] } as const
  const where = (s: EncryptedServer) => s.addr || s.host
  const detail = (s: EncryptedServer) => [s.addr ? s.host : '', protoName(s.proto), s.port !== (s.proto === 'doh' ? 443 : 853) ? `port ${s.port}` : ''].filter(Boolean).join(' · ')
  const n = (x: number) => x.toLocaleString()
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />DNS</h1><p>Local hostnames, DNS filtering, DNSSEC validation, and encrypted upstream DNS.</p></div></div>

  <section class="card card-pad stack">
    <div class="field"><span class="label">Upstream DNS</span>
      <div class="now">
        {#if encOn}<Icon name="lock" size={14} stroke={2.2} /><b>{encryptedLabel(dns)}</b><span class="muted">Encrypted</span>
        {:else if dns.upstream === 'custom'}<b class="mono">{dns.servers.join(', ')}</b><span class="muted">Custom servers</span>
        {:else}<b class="mono">{isp.length ? isp.join(', ') : 'Waiting for WAN connection'}</b><span class="muted">Automatic (from ISP)</span>{/if}
      </div>
      <span class="hint">{encOn ? 'Plain DNS servers under System › General apply when encrypted DNS is disabled. ' : ''}<a href="#/system/general">Change DNS servers</a></span>
    </div>
    <div class="sep"></div>
    <div class="fb">
      <Toggle bind:checked={dns.dnssec} disabled={readOnly()} label="Validate DNSSEC signatures" />
      <span class="hint">Rejects forged DNS responses for signed domains. Requires DNSSEC-capable upstream servers (supported by all encrypted providers).</span>
    </div>
  </section>

  <div class="sec"><div class="section-title">Host overrides</div>{#if !readOnly()}<button class="btn sm" onclick={() => dns.hosts.push({ name: '', ip: '' })}><Icon name="plus" size={15} />Add</button>{/if}</div>
  <div class="card table-wrap">
    <table class="t tcards" use:labels><thead><tr><th>Hostname</th><th>IP address</th><th></th></tr></thead>
      <tbody>
        {#each dns.hosts as h, i}
          {@const ne = e(`dns.hosts[${i}].name`)}
          {@const ie = e(`dns.hosts[${i}].ip`)}
          <tr>
            <td><input class="input mono" bind:value={h.name} disabled={readOnly()} placeholder="nas.lan" class:invalid={ne} />{#if ne}<span class="err row-err">{ne}</span>{/if}</td>
            <td><input class="input mono" bind:value={h.ip} disabled={readOnly()} placeholder="192.168.1.10" class:invalid={ie} />{#if ie}<span class="err row-err">{ie}</span>{/if}</td>
            <td class="actions">{#if !readOnly()}<button class="btn ghost icon" title="Remove" onclick={() => dns.hosts.splice(i, 1)}><Icon name="trash" size={16} /></button>{/if}</td>
          </tr>
        {:else}<tr><td colspan="3" class="empty">Devices with DHCP hostnames resolve automatically as name.{app.rs!.candidate.system.domain}.</td></tr>{/each}
      </tbody></table>
  </div>

  <div class="sec"><div class="section-title">DNS filtering</div>{#if filterLive?.enabled}<span class="badge green">{n(filterLive.rules)} rules · {n(filterLive.blocked)} blocked</span>{/if}</div>
  <section class="card card-pad stack">
    <div class="fb">
      <Toggle bind:checked={dns.filter.enabled} disabled={readOnly()} label="Block malicious domains, trackers, and ads" />
      <span class="hint">GateNova answers blocked names itself, with NXDOMAIN. Works with plain and encrypted upstream DNS.</span>
    </div>
    {#if dns.filter.enabled}
      <div class="presets">
        <label class="chkcard"><input type="checkbox" bind:checked={dns.filter.malware} disabled={readOnly()} /><span><b>Malware &amp; phishing</b><span class="hint">Phishing, malware, and cryptomining domains.</span></span></label>
        <label class="chkcard"><input type="checkbox" bind:checked={dns.filter.ads} disabled={readOnly()} /><span><b>Ads &amp; trackers</b><span class="hint">Ad networks and trackers, chosen so that sites keep working.</span></span></label>
      </div>
      <div class="field">
        <label for="fcl">Custom blocklist URLs (optional, one https:// URL per line)</label>
        <textarea id="fcl" class="input mono" rows="2" bind:value={customLists} disabled={readOnly()} placeholder="https://example.com/blocklist.txt" class:invalid={listErr} spellcheck="false"></textarea>
        <span class="hint">Hosts files, Adblock rules (||domain^), or plain domain lists, refreshed every 24 hours. For broader blocking, add a larger list such as <a href="https://github.com/hagezi/dns-blocklists" target="_blank" rel="noopener noreferrer">HaGeZi's</a>.</span>
        <span class="err">{listErr}</span>
      </div>
      <div class="grid2">
        <div class="field">
          <label for="fbd">Always block domains</label>
          <textarea id="fbd" class="input mono" rows="3" bind:value={blockedDoms} disabled={readOnly()} placeholder={'ads.example.com\ntracker.example.net'} class:invalid={blockErr} spellcheck="false"></textarea>
          <span class="err">{blockErr}</span>
        </div>
        <div class="field">
          <label for="fad">Always allow exceptions</label>
          <textarea id="fad" class="input mono" rows="3" bind:value={allowedDoms} disabled={readOnly()} placeholder="safe.example.com" class:invalid={allowErr} spellcheck="false"></textarea>
          <span class="hint">Allowlist entries override all blocklists, including subdomains.</span>
          <span class="err">{allowErr}</span>
        </div>
      </div>
      {#if dns.filter.malware || dns.filter.ads}
        <p class="muted small srcnote">Lists by ShieldNova, free for personal use. Business use needs a license: <a href="https://novaod.com/licensing" target="_blank" rel="noopener noreferrer">novaod.com/licensing</a>.</p>
      {/if}
      {#if filterLive}
        <div class="row wrap fstat">
          <span class="muted small">{filterLive.updated ? `Lists updated ${since(filterLive.updated)} ago` : 'Lists update automatically after applying.'}{#if filterLive.error} · <span class="bad">{filterLive.error}</span>{/if}</span>
          {#if !readOnly()}<button type="button" class="btn sm" disabled={refreshing} onclick={refreshLists}><Icon name="refresh" size={14} />{refreshing ? 'Refreshing…' : 'Refresh lists'}</button>{/if}
        </div>
        {#if filterLive.top_blocked?.length}
          <details class="topblk">
            <summary>Top blocked domains ({filterLive.top_blocked.length})</summary>
            <div class="topgrid">
              {#each filterLive.top_blocked as b}
                <div class="toprow"><span class="mono">{b.domain}</span><span class="muted">{n(b.count)}</span></div>
              {/each}
            </div>
          </details>
        {/if}
      {/if}
    {/if}
  </section>

  <div class="sec"><div class="section-title">Encrypted DNS</div><span class="badge">Advanced</span></div>
  <section class="card card-pad stack">
    <div class="fb">
      <Toggle checked={encOn} disabled={readOnly()} onchange={(v: boolean) => setEncrypted(v)} label="Encrypt lookups (DNS over TLS or HTTPS)" />
      <span class="hint">Encrypts upstream DNS queries in transit, replacing the plain DNS servers in System › General while enabled.</span>
    </div>
    {#if encOn}
      <div class="choices" role="radiogroup" aria-label="Encrypted DNS provider">
        {#each choices as ch}
          <button type="button" class="choice" class:on={dns.encrypted.provider === ch.id} disabled={readOnly()} role="radio" aria-checked={dns.encrypted.provider === ch.id} onclick={() => pick(ch.id)}>
            <b>{ch.name}</b><span class="mono-ish">{ch.sub}</span>
          </button>
        {/each}
      </div>
      <span class="err">{e('dns.encrypted.provider')}</span>

      {#if preset}
        <div class="field"><span class="label">Protocol</span>
          <div class="seg" role="radiogroup" aria-label="Encrypted DNS protocol">
            <button type="button" role="radio" aria-checked={dns.encrypted.protocol === 'dot'} class:on={dns.encrypted.protocol === 'dot'} disabled={readOnly()} onclick={() => (dns.encrypted.protocol = 'dot')}>DNS over TLS</button>
            <button type="button" role="radio" aria-checked={dns.encrypted.protocol === 'doh'} class:on={dns.encrypted.protocol === 'doh'} disabled={readOnly()} onclick={() => (dns.encrypted.protocol = 'doh')}>DNS over HTTPS</button>
          </div>
          <span class="hint">TLS uses port 853; HTTPS uses port 443 when port 853 is blocked. Servers: <span class="mono">{preset.addrs.join(', ')}</span>{preset.note ? ` · ${preset.note}` : ''}.</span>
          <span class="err">{e('dns.encrypted.protocol')}</span>
        </div>
      {:else if dns.encrypted.provider === 'dnsnova'}
        <div class="field"><label for="dn">Your DNSNova server</label>
          <input id="dn" class="input mono" bind:value={encServers} disabled={readOnly()} placeholder="dns.example.com" class:invalid={encErr} autocomplete="off" spellcheck="false" />
          <span class="hint">Enter the hostname for DNS over TLS, or the DNS over HTTPS URL (<span class="mono">https://…</span>) if only port 443 is open.</span>
          <span class="err">{encErr}</span>
        </div>
      {:else}
        <div class="field"><label for="es">Encrypted DNS servers (one per line, up to 4)</label>
          <textarea id="es" class="input mono" rows="3" bind:value={encServers} disabled={readOnly()} placeholder={'tls://dns.example.com\nhttps://dns.example.net/dns-query'} class:invalid={encErr} spellcheck="false"></textarea>
          <span class="hint"><span class="mono">tls://</span> for DNS over TLS (port 853), <span class="mono">https://</span> for DNS over HTTPS. Tried in order.</span>
          <span class="err">{encErr}</span>
        </div>
      {/if}
      {#if lookups}<p class="hint">The server hostname is resolved once via ISP DNS; all subsequent lookups use encrypted DNS.</p>{/if}

      <div class="fb">
        <Toggle bind:checked={dns.encrypted.fallback} disabled={readOnly()} label="Fall back to unencrypted ISP DNS during outages" />
        <span class="hint">{dns.encrypted.fallback
          ? 'Queries continue via ISP DNS if all encrypted servers are unreachable, without encryption.'
          : 'When disabled, uncached queries fail until an encrypted server responds.'}</span>
      </div>
    {/if}
  </section>

  {#if live}
    {@const [tone, label] = stateBadge[live.state]}
    <div class="sec"><div class="section-title">Encrypted DNS status</div><span class="badge {tone}">{label}</span></div>
    {#if live.state !== 'ok' && live.message}
      <div class="callout {live.state === 'starting' ? '' : 'warn'} below"><Icon name={live.state === 'starting' ? 'clock' : 'alert'} /><div>{live.message.replace(/\.+$/, '')}.{live.state === 'down' ? ' Uncached queries will fail until a server responds.' : ''}</div></div>
    {/if}
    <div class="card">
      {#each live.servers as s, i}
        <div class="srv" class:first={i === 0}>
          <span class="dot {s.state === 'ok' ? 'green' : s.state === 'failing' ? 'red' : ''}"></span>
          <div class="who"><b class="mono">{where(s)}</b><span class="muted small">{detail(s)}</span></div>
          <div class="what">
            {#if s.state === 'ok'}<span class="mono">{s.latency_ms.toFixed(1)} ms</span><span class="muted small">{s.last_ok ? 'responded ' + since(s.last_ok) + ' ago' : ''}</span>
            {:else if s.state === 'failing'}<span class="bad">{s.last_error}</span><span class="muted small">{s.last_error_at ? since(s.last_error_at) + ' ago' : ''}</span>
            {:else}<span class="muted">Checking…</span>{/if}
          </div>
        </div>
      {/each}
      <div class="tally muted small">
        <span><b>{n(live.encrypted)}</b> encrypted</span>
        {#if live.fallback || live.clear}<span><b>{n(live.clear)}</b> unencrypted fallback</span>{/if}
        <span><b>{n(live.failed)}</b> failed</span>
        <span>since service start</span>
      </div>
    </div>
  {/if}

  {#if !readOnly()}<div class="form-actions sp"><button class="btn primary" onclick={save}>Save</button></div>{/if}
</div>

<style>
  .sec { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin: 26px 0 10px; }
  .sec .section-title { margin: 0; }
  .sp { margin-top: 16px; }
  .row-err { display: block; font-size: 12px; color: var(--red-text); margin-top: 4px; }
  p.hint { margin: 0; }
  .seg button { display: inline-flex; align-items: center; gap: 5px; }
  .choices { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 8px; }
  .choice { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; padding: 10px 12px; border-radius: var(--radius-sm);
    border: 1px solid var(--border-2); background: var(--field); color: var(--text); cursor: pointer; text-align: left; font: inherit; }
  .choice b { font-size: 13.5px; font-weight: 600; }
  .choice .mono-ish { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .choice:hover { border-color: var(--accent-line); }
  .choice.on { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: var(--accent-soft); }
  .choice:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .fb { display: flex; flex-direction: column; gap: 6px; }
  .fb .hint { padding-left: 46px; }
  .sep { height: 1px; background: var(--border); margin: 4px 0; }
  .now { display: flex; align-items: center; flex-wrap: wrap; gap: 4px 10px; padding: 4px 0 2px; }
  .now b { font-weight: 600; font-size: 14px; overflow-wrap: anywhere; }
  .below { margin-bottom: 10px; }
  .srv { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 12px; padding: 12px 16px; border-top: 1px solid var(--border); }
  .srv.first { border-top: 0; }
  .who, .what { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .who b { font-weight: 600; font-size: 13.5px; overflow-wrap: anywhere; }
  .what { align-items: flex-end; text-align: right; }
  .bad { color: var(--red-text); font-size: 13px; overflow-wrap: anywhere; }
  .tally { display: flex; flex-wrap: wrap; gap: 6px 16px; padding: 10px 16px; border-top: 1px solid var(--border); }
  .tally b { color: var(--text); font-weight: 600; font-variant-numeric: tabular-nums; }
  .presets { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .chkcard { display: flex; gap: 10px; align-items: flex-start; padding: 12px 14px; border: 1px solid var(--border-2); border-radius: var(--radius-sm); background: var(--field); cursor: pointer; }
  .chkcard input { margin-top: 3px; flex: none; }
  .chkcard > span { display: flex; flex-direction: column; gap: 2px; font-size: 13.5px; }
  .srcnote { margin: 0; }
  .srcnote a, .field .hint a { color: var(--accent-text); }
  .fstat { justify-content: space-between; align-items: center; gap: 10px; padding-top: 4px; border-top: 1px solid var(--border); }
  .topblk summary { cursor: pointer; font-size: 13px; color: var(--muted); }
  .topgrid { display: flex; flex-direction: column; gap: 4px; margin-top: 8px; }
  .toprow { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; font-size: 12.5px; padding: 4px 8px; border-radius: 6px; background: var(--card-2); }
  .toprow .mono { min-width: 0; overflow-wrap: anywhere; }
  .toprow .muted { flex: none; }
  @media (max-width: 640px) {
    .presets { grid-template-columns: 1fr; }
    .srv { grid-template-columns: auto 1fr; }
    .what { grid-column: 2; align-items: flex-start; text-align: left; }
    .fb .hint { padding-left: 0; }
  }
</style>
