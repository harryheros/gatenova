<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { labels } from '../lib/labels'
  import { app, readOnly, saveCandidate, clone, fieldErr, toast, refreshStatus } from '../lib/store.svelte'
  import { api, get, post } from '../lib/api'
  import { providers, protoName, needsLookup, encryptedLabel } from '../lib/dns'
  import { since } from '../lib/format'
  import type {
    FieldError, DNSConfig, DNSFilter, RecursiveDNS, DoQConfig, DNSForward, DNSGroup, NODConfig,
    EncryptedServer, DNSFilterWhy, DNSNODStatus, DNSQueryLogResponse,
  } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  const defFilter = (): DNSFilter => ({ enabled: false, malware: true, ads: false, custom_lists: [], blocked_domains: [], allowed_domains: [] })
  const defRecursive = (): RecursiveDNS => ({ enabled: false, qname_minimisation: true, ipv6: true, fallback: true })
  const defDoQ = (): DoQConfig => ({ enabled: false, servers: [] })
  const defNOD = (): NODConfig => ({ enabled: false, ignore: [] })
  const normalizeDNS = (d: DNSConfig) => ({
    ...d,
    filter: { ...defFilter(), ...(d.filter ?? {}) },
    recursive: { ...defRecursive(), ...(d.recursive ?? {}) },
    doq: { ...defDoQ(), ...(d.doq ?? {}), servers: [...(d.doq?.servers ?? [])] },
    forward: (d.forward ?? []).map(f => ({ domain: f.domain, servers: [...f.servers] })),
    groups: (d.groups ?? []).map(g => ({
      lan: g.lan,
      filter: (g.filter ?? '') as '' | 'on' | 'off',
      isolate_local: !!g.isolate_local,
      blocked_domains: [...(g.blocked_domains ?? [])],
      allowed_domains: [...(g.allowed_domains ?? [])],
    })),
    nod: { ...defNOD(), ...(d.nod ?? {}), ignore: [...(d.nod?.ignore ?? [])] },
  })

  type ForwardRow = { domain: string; serversText: string }
  type GroupRow = { lan: string; filter: '' | 'on' | 'off'; isolate_local: boolean; blockedText: string; allowedText: string }

  const toForwardRows = (xs: DNSForward[]): ForwardRow[] => xs.map(f => ({ domain: f.domain, serversText: f.servers.join(', ') }))
  const toGroupRows = (xs: DNSGroup[]): GroupRow[] => xs.map(g => ({
    lan: g.lan,
    filter: (g.filter ?? '') as '' | 'on' | 'off',
    isolate_local: !!g.isolate_local,
    blockedText: (g.blocked_domains ?? []).join(', '),
    allowedText: (g.allowed_domains ?? []).join(', '),
  }))

  let dns = $state(normalizeDNS(clone(app.rs!.candidate.dns)))
  let encServers = $state(app.rs!.candidate.dns.encrypted.servers.join('\n'))
  let doqServers = $state((app.rs!.candidate.dns.doq?.servers ?? []).join('\n'))
  let customLists = $state((app.rs!.candidate.dns.filter?.custom_lists ?? []).join('\n'))
  let blockedDoms = $state((app.rs!.candidate.dns.filter?.blocked_domains ?? []).join('\n'))
  let allowedDoms = $state((app.rs!.candidate.dns.filter?.allowed_domains ?? []).join('\n'))
  let nodIgnore = $state((app.rs!.candidate.dns.nod?.ignore ?? []).join('\n'))
  let forwardRows = $state<ForwardRow[]>(toForwardRows(app.rs!.candidate.dns.forward ?? []))
  let groupRows = $state<GroupRow[]>(toGroupRows(app.rs!.candidate.dns.groups ?? []))

  let refreshing = $state(false)
  let clearingCache = $state(false)
  let errs = $state<FieldError[]>([])

  // Interactive rule match checker
  let checkDomain = $state('')
  let checkingRule = $state(false)
  let checkResult = $state<DNSFilterWhy | null>(null)
  let checkErr = $state('')

  // First-seen domains (informational NOD)
  let nodData = $state<DNSNODStatus | null>(null)
  let nodLoading = $state(false)

  // Temporary in-memory query log (admin-only)
  let qlData = $state<DNSQueryLogResponse | null>(null)
  let qlMinutes = $state(15)
  let qlFullIP = $state(false)
  let qlSearch = $state('')
  let qlBusy = $state(false)

  $effect(() => {
    app.rev
    untrack(() => {
      const next = normalizeDNS(clone(app.rs!.candidate.dns))
      dns = next
      errs = []
      encServers = next.encrypted.servers.join('\n')
      doqServers = (next.doq.servers ?? []).join('\n')
      customLists = next.filter.custom_lists.join('\n')
      blockedDoms = next.filter.blocked_domains.join('\n')
      allowedDoms = next.filter.allowed_domains.join('\n')
      nodIgnore = (next.nod.ignore ?? []).join('\n')
      forwardRows = toForwardRows(next.forward)
      groupRows = toGroupRows(next.groups)
    })
  })

  const lans = $derived(app.rs!.candidate.lans)
  const isp = $derived(app.status?.dns.isp ?? [])
  const encOn = $derived(dns.upstream === 'encrypted')
  const recOn = $derived(dns.recursive.enabled)
  function setEncrypted(on: boolean) {
    dns.upstream = on ? 'encrypted' : dns.servers.length ? 'custom' : 'auto'
  }
  const live = $derived(app.status?.dns.encrypted)
  const filterLive = $derived(app.status?.dns.filter)
  const recLive = $derived(app.status?.dns.recursive)
  const preset = $derived(providers.find(p => p.id === dns.encrypted.provider))
  const lookups = $derived(!preset && encServers.split(/\n/).some(needsLookup))

  const splitLines = (s: string) => s.split(/[\n,]+/).map(x => x.trim()).filter(Boolean)

  async function save() {
    // Compact blank rows in local state first so backend FieldError indices
    // always line up with the visible rows.
    dns.hosts = dns.hosts.filter(h => h.name.trim() || h.ip.trim())
    forwardRows = forwardRows.filter(r => r.domain.trim() || r.serversText.trim())
    groupRows = groupRows.filter(g => g.lan)

    const d: DNSConfig = clone(dns)
    d.encrypted.servers = encServers.split(/\n/).map(s => s.trim()).filter(Boolean)
    if (d.encrypted.provider !== 'dnsnova' && d.encrypted.provider !== 'custom') d.encrypted.servers = []
    d.filter = {
      ...dns.filter,
      custom_lists: customLists.split(/\n/).map(s => s.trim()).filter(Boolean),
      blocked_domains: splitLines(blockedDoms),
      allowed_domains: splitLines(allowedDoms),
    }

    // Keep additive fields omitted when unused so minimal configs stay clean
    // and match Go omitempty serialization (avoiding spurious rebase diffs).
    if (dns.recursive.enabled) {
      d.recursive = { ...dns.recursive }
    } else {
      delete d.recursive
    }

    const doqList = doqServers.split(/\n/).map(s => s.trim()).filter(Boolean)
    if (dns.doq.enabled || doqList.length > 0) {
      d.doq = { enabled: dns.doq.enabled, ...(doqList.length ? { servers: doqList } : {}) }
    } else {
      delete d.doq
    }

    const fwds = forwardRows.map(r => ({ domain: r.domain.trim(), servers: splitLines(r.serversText) }))
    if (fwds.length > 0) d.forward = fwds
    else delete d.forward

    const grps = groupRows.map(g => {
      const bd = splitLines(g.blockedText)
      const ad = splitLines(g.allowedText)
      return {
        lan: g.lan,
        ...(g.filter ? { filter: g.filter } : {}),
        ...(g.isolate_local ? { isolate_local: true } : {}),
        ...(bd.length ? { blocked_domains: bd } : {}),
        ...(ad.length ? { allowed_domains: ad } : {}),
      }
    })
    if (grps.length > 0) d.groups = grps
    else delete d.groups

    const nodIg = splitLines(nodIgnore)
    if (dns.nod.enabled) {
      d.nod = { enabled: true, ...(nodIg.length ? { ignore: nodIg } : {}) }
    } else {
      delete d.nod
    }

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

  async function clearCache() {
    clearingCache = true
    try {
      await post('/v1/dns/cache/clear')
      toast('ok', 'DNS cache cleared.')
    } catch (err) { toast('err', (err as Error).message) }
    finally { clearingCache = false }
  }

  async function runRuleCheck() {
    const name = checkDomain.trim()
    if (!name) return
    checkingRule = true
    checkErr = ''
    try {
      checkResult = await post<DNSFilterWhy>('/v1/dns/filter/why', { name })
    } catch (err) {
      checkResult = null
      checkErr = (err as Error).message
    } finally {
      checkingRule = false
    }
  }

  async function loadNOD() {
    nodLoading = true
    try {
      nodData = await get<DNSNODStatus>('/v1/dns/nod')
    } catch (err) { toast('err', (err as Error).message) }
    finally { nodLoading = false }
  }

  async function loadQueryLog() {
    if (readOnly()) return
    qlBusy = true
    try {
      const q = qlSearch.trim() ? `&q=${encodeURIComponent(qlSearch.trim())}` : ''
      qlData = await get<DNSQueryLogResponse>(`/v1/dns/querylog?limit=200${q}`)
    } catch (err) { toast('err', (err as Error).message) }
    finally { qlBusy = false }
  }

  async function startQueryLog() {
    qlBusy = true
    try {
      qlData = await post<DNSQueryLogResponse>('/v1/dns/querylog', { minutes: qlMinutes, full_ip: qlFullIP })
      toast('ok', 'Temporary DNS query log started (recorded in Audit Log).')
    } catch (err) { toast('err', (err as Error).message) }
    finally { qlBusy = false }
  }

  async function stopQueryLog() {
    qlBusy = true
    try {
      await api('DELETE', '/v1/dns/querylog')
      qlData = { state: { on: false, full_ip: false, count: 0 }, entries: [] }
      toast('ok', 'DNS query log stopped and cleared from memory.')
    } catch (err) { toast('err', (err as Error).message) }
    finally { qlBusy = false }
  }

  function addGroup() {
    const used = new Set(groupRows.map(g => g.lan))
    const nextLan = lans.find(l => !used.has(l.id))
    if (!nextLan) return
    groupRows.push({ lan: nextLan.id, filter: '', isolate_local: nextLan.role === 'guest', blockedText: '', allowedText: '' })
  }

  const e = (p: string) => fieldErr(errs, p)
  const encErr = $derived(e('dns.encrypted.servers') || errs.find(x => x.path.startsWith('dns.encrypted.servers['))?.message || '')
  const doqErr = $derived(e('dns.doq.servers') || errs.find(x => x.path.startsWith('dns.doq.servers['))?.message || '')
  const listErr = $derived(e('dns.filter.custom_lists') || errs.find(x => x.path.startsWith('dns.filter.custom_lists['))?.message || '')
  const blockErr = $derived(e('dns.filter.blocked_domains') || errs.find(x => x.path.startsWith('dns.filter.blocked_domains['))?.message || '')
  const allowErr = $derived(e('dns.filter.allowed_domains') || errs.find(x => x.path.startsWith('dns.filter.allowed_domains['))?.message || '')
  const nodErr = $derived(e('dns.nod.ignore') || errs.find(x => x.path.startsWith('dns.nod.ignore['))?.message || '')
  const choices = [
    ...providers.map(p => ({ id: p.id, name: p.name, sub: p.addrs[0] })),
    { id: 'dnsnova', name: 'Your DNSNova', sub: 'Your own server' },
    { id: 'custom', name: 'Custom', sub: 'Any TLS, HTTPS, or QUIC server' },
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
  <div class="page-head">
    <div><h1><PageMark />DNS</h1><p>Local hostnames, recursive resolution, conditional forwarding, per-network filtering, and encrypted upstream DNS.</p></div>
    {#if !readOnly()}
      <div class="actions">
        <button type="button" class="btn" disabled={clearingCache} onclick={clearCache}><Icon name="refresh" size={14} />{clearingCache ? 'Clearing…' : 'Clear DNS cache'}</button>
      </div>
    {/if}
  </div>

  <section class="card card-pad stack">
    <div class="field"><span class="label">Resolution mode</span>
      <div class="now">
        {#if recOn}<Icon name="dns" size={14} stroke={2.2} /><b>Built-in recursive resolver</b><span class="muted">{dns.recursive.fallback ? 'Direct from root servers with fallback' : 'Direct from root servers'}</span>
        {:else if encOn}<Icon name="lock" size={14} stroke={2.2} /><b>{encryptedLabel(dns)}</b><span class="muted">Encrypted</span>
        {:else if dns.upstream === 'custom'}<b class="mono">{dns.servers.join(', ')}</b><span class="muted">Custom servers</span>
        {:else}<b class="mono">{isp.length ? isp.join(', ') : 'Waiting for WAN connection'}</b><span class="muted">Automatic (from ISP)</span>{/if}
      </div>
      <span class="hint">{encOn || recOn ? 'Your upstream choice under System › General is preserved for fallback and rollback. ' : ''}<a href="#/system/general">Change plain DNS servers</a></span>
    </div>
    <div class="sep"></div>
    <div class="fb">
      <Toggle bind:checked={dns.recursive.enabled} disabled={readOnly()} label="Resolve directly from root servers (built-in recursive resolver)" />
      <span class="hint">Resolves names directly from authoritative name servers without forwarding queries to a third-party resolver. Your existing upstream setting is kept intact as fallback.</span>
    </div>
    {#if dns.recursive.enabled}
      <div class="subopts stack">
        <div class="fb">
          <Toggle bind:checked={dns.recursive.qname_minimisation} disabled={readOnly()} label="Minimize query names (QNAME minimization)" />
          <span class="hint">Sends each authoritative server only the label it needs instead of the full domain name.</span>
        </div>
        <div class="fb">
          <Toggle bind:checked={dns.recursive.ipv6} disabled={readOnly()} label="Query authoritative servers over IPv6 when available" />
          <span class="hint">Automatically skips IPv6 if unreachable.</span>
        </div>
        <div class="fb">
          <Toggle bind:checked={dns.recursive.fallback} disabled={readOnly()} label="Fall back to configured upstream when authoritative servers cannot be reached" />
          <span class="hint">Never falls back after a DNSSEC validation failure.</span>
        </div>
      </div>
      {#if recLive}
        <div class="tally muted small recstat">
          <span><span class="dot {recLive.healthy ? 'green' : 'red'}"></span> {recLive.healthy ? 'Healthy' : 'Degraded'}</span>
          <span><b>{n(recLive.queries)}</b> lookups</span>
          {#if recLive.dnssec}<span><b>{n(recLive.secure)}</b> DNSSEC valid · <b>{n(recLive.bogus)}</b> bogus blocked</span>{/if}
          {#if recLive.p50_ms > 0}<span>median <b>{recLive.p50_ms.toFixed(1)} ms</b> (p95 {recLive.p95_ms.toFixed(1)} ms)</span>{/if}
          {#if recLive.intercepted}<span class="bad">Upstream DNS interception detected</span>{/if}
        </div>
      {/if}
    {/if}
    <div class="sep"></div>
    <div class="fb">
      <Toggle checked={recOn && dns.dnssec} disabled={readOnly() || !recOn} onchange={(v: boolean) => { dns.dnssec = v }} label="Validate DNSSEC signatures" />
      <span class="hint">{recOn
        ? 'Rejects forged DNS responses for signed domains by validating signatures locally from the root.'
        : 'Without the built-in recursive resolver above, validation depends on your DNS provider.'}</span>
      {#if !recOn && dns.dnssec}
        <div class="callout warn"><Icon name="alert" /><div>Your DNSSEC setting is kept, but signatures are not checked on this device. Enable the built-in recursive resolver above to check them here.</div></div>
      {/if}
    </div>
  </section>

  <div class="sec"><div class="section-title">Host overrides</div>{#if !readOnly()}<button type="button" class="btn sm" onclick={() => dns.hosts.push({ name: '', ip: '' })}><Icon name="plus" size={15} />Add</button>{/if}</div>
  <div class="card table-wrap">
    <table class="t tcards" use:labels><thead><tr><th>Hostname</th><th>IP address</th><th></th></tr></thead>
      <tbody>
        {#each dns.hosts as h, i}
          {@const ne = e(`dns.hosts[${i}].name`)}
          {@const ie = e(`dns.hosts[${i}].ip`)}
          <tr>
            <td><input class="input mono" bind:value={h.name} disabled={readOnly()} placeholder="nas.lan" class:invalid={ne} />{#if ne}<span class="err row-err">{ne}</span>{/if}</td>
            <td><input class="input mono" bind:value={h.ip} disabled={readOnly()} placeholder="192.168.1.10" class:invalid={ie} />{#if ie}<span class="err row-err">{ie}</span>{/if}</td>
            <td class="actions">{#if !readOnly()}<button type="button" class="btn ghost icon" title="Remove" onclick={() => dns.hosts.splice(i, 1)}><Icon name="trash" size={16} /></button>{/if}</td>
          </tr>
        {:else}<tr><td colspan="3" class="empty">Devices with DHCP hostnames resolve automatically as name.{app.rs!.candidate.system.domain}.</td></tr>{/each}
      </tbody></table>
  </div>

  <div class="sec"><div class="section-title">Conditional domain forwarding</div>{#if !readOnly()}<button type="button" class="btn sm" onclick={() => forwardRows.push({ domain: '', serversText: '' })}><Icon name="plus" size={15} />Add</button>{/if}</div>
  {#if e('dns.forward')}<span class="err row-err">{e('dns.forward')}</span>{/if}
  <div class="card table-wrap">
    <table class="t tcards" use:labels><thead><tr><th>Domain or reverse zone</th><th>Target DNS servers</th><th></th></tr></thead>
      <tbody>
        {#each forwardRows as fw, i}
          {@const de = e(`dns.forward[${i}].domain`)}
          {@const se = e(`dns.forward[${i}].servers`) || errs.find(x => x.path.startsWith(`dns.forward[${i}].servers[`))?.message || ''}
          <tr>
            <td><input class="input mono" bind:value={fw.domain} disabled={readOnly()} placeholder="corp.example.com" class:invalid={de} />{#if de}<span class="err row-err">{de}</span>{/if}</td>
            <td><input class="input mono" bind:value={fw.serversText} disabled={readOnly()} placeholder="10.0.0.53, 10.0.0.54" class:invalid={se} />{#if se}<span class="err row-err">{se}</span>{/if}</td>
            <td class="actions">{#if !readOnly()}<button type="button" class="btn ghost icon" title="Remove" onclick={() => forwardRows.splice(i, 1)}><Icon name="trash" size={16} /></button>{/if}</td>
          </tr>
        {:else}<tr><td colspan="3" class="empty">Forward private domains (such as Active Directory or VPN zones) to internal servers without leaking them upstream.</td></tr>{/each}
      </tbody></table>
  </div>

  <div class="sec"><div class="section-title">DNS filtering</div>{#if filterLive?.enabled}<span class="badge green">{n(filterLive.rules)} rules · {n(filterLive.blocked)} blocked</span>{/if}</div>
  <section class="card card-pad stack">
    <div class="fb">
      <Toggle bind:checked={dns.filter.enabled} disabled={readOnly()} label="Block malicious domains, trackers, and ads" />
      <span class="hint">GateNova answers blocked names itself with NXDOMAIN and also blocks trackers hidden behind CNAME aliases.</span>
      {#if !dns.filter.enabled && errs.find(x => x.path.startsWith('dns.filter.'))}
        <span class="err">{errs.find(x => x.path.startsWith('dns.filter.'))?.message}</span>
      {/if}
    </div>
    {#if dns.filter.enabled}
      <div class="presets">
        <label class="chkcard"><input type="checkbox" bind:checked={dns.filter.malware} disabled={readOnly()} /><span><b>Malware &amp; phishing</b><span class="hint">Phishing, malware, and cryptomining domains.</span></span></label>
        <label class="chkcard"><input type="checkbox" bind:checked={dns.filter.ads} disabled={readOnly()} /><span><b>Ads &amp; trackers</b><span class="hint">Ad networks and trackers, chosen so that sites keep working.</span></span></label>
      </div>
      <div class="field">
        <label for="fcl">Custom blocklist URLs (optional, one https:// URL per line)</label>
        <textarea id="fcl" class="input mono" rows="2" bind:value={customLists} disabled={readOnly()} placeholder="https://example.com/blocklist.txt" class:invalid={listErr} spellcheck="false"></textarea>
        <span class="hint">Hosts files, Adblock rules (||domain^), RPZ zones, or plain domain lists, refreshed every 24 hours.</span>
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
        <p class="muted small srcnote">Lists by ShieldNova, made alongside GateNova to block precisely rather than broadly. Free for personal use; business use needs a license: <a href="https://novaod.com/licensing" target="_blank" rel="noopener noreferrer">novaod.com/licensing</a>.</p>
      {/if}
      {#if filterLive}
        <div class="row wrap fstat">
          <span class="muted small">{filterLive.updated ? `Lists updated ${since(filterLive.updated)} ago` : 'Lists update automatically after applying.'}{#if filterLive.error} · <span class="bad">{filterLive.error}</span>{/if}</span>
          {#if !readOnly()}<button type="button" class="btn sm" disabled={refreshing} onclick={refreshLists}><Icon name="refresh" size={14} />{refreshing ? 'Refreshing…' : 'Refresh lists'}</button>{/if}
        </div>
      {/if}
      <div class="sep"></div>
      <div class="field">
        <label for="why-dom">Check whether a domain is blocked</label>
        <div class="row">
          <input id="why-dom" class="input mono grow" bind:value={checkDomain} placeholder="ads.example.com" onkeydown={(ev: KeyboardEvent) => ev.key === 'Enter' && runRuleCheck()} />
          <button type="button" class="btn" disabled={checkingRule || !checkDomain.trim()} onclick={runRuleCheck}>{checkingRule ? 'Checking…' : 'Test domain'}</button>
        </div>
        {#if checkErr}<span class="err">{checkErr}</span>{/if}
        {#if checkResult}
          <div class="whyres">
            {#if !checkResult.enabled}
              <span class="badge">Filtering not applied yet</span>
            {:else if checkResult.blocked}
              <span class="badge red">Blocked</span>
              <span class="muted small">Matched: <span class="mono">{checkResult.blocked_by.join(', ')}</span></span>
            {:else if checkResult.allowed_by.length}
              <span class="badge green">Allowed by exception</span>
              <span class="muted small">Matched: <span class="mono">{checkResult.allowed_by.join(', ')}</span></span>
            {:else}
              <span class="badge green">Allowed</span>
              <span class="muted small">Not matched by any active blocklist.</span>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <div class="sec"><div class="section-title">Per-network DNS policies</div>{#if !readOnly() && groupRows.length < lans.length}<button type="button" class="btn sm" onclick={addGroup}><Icon name="plus" size={15} />Add network</button>{/if}</div>
  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th>Network</th><th>Filtering</th><th>Local names</th><th>Extra block / allow</th><th></th></tr></thead>
      <tbody>
        {#each groupRows as g, i}
          {@const le = e(`dns.groups[${i}].lan`)}
          {@const be = errs.find(x => x.path.startsWith(`dns.groups[${i}].blocked_domains`))?.message || ''}
          {@const ae = errs.find(x => x.path.startsWith(`dns.groups[${i}].allowed_domains`))?.message || ''}
          <tr>
            <td>
              <select class="input" bind:value={g.lan} disabled={readOnly()} class:invalid={le}>
                {#each lans as l}<option value={l.id}>{l.name} ({l.address})</option>{/each}
              </select>
              {#if le}<span class="err row-err">{le}</span>{/if}
            </td>
            <td>
              <select class="input" bind:value={g.filter} disabled={readOnly()}>
                <option value="">Follow global</option>
                <option value="on">Always filter</option>
                <option value="off">Unfiltered</option>
              </select>
            </td>
            <td>
              <Toggle bind:checked={g.isolate_local} disabled={readOnly()} label="Hide local hosts" />
            </td>
            <td>
              <div class="stack" style="gap:6px">
                <input class="input mono" bind:value={g.blockedText} disabled={readOnly()} placeholder="Block: tiktok.com, …" class:invalid={be} />
                {#if be}<span class="err row-err">{be}</span>{/if}
                <input class="input mono" bind:value={g.allowedText} disabled={readOnly()} placeholder="Allow: portal.example" class:invalid={ae} />
                {#if ae}<span class="err row-err">{ae}</span>{/if}
              </div>
            </td>
            <td class="actions">{#if !readOnly()}<button type="button" class="btn ghost icon" title="Remove" onclick={() => groupRows.splice(i, 1)}><Icon name="trash" size={16} /></button>{/if}</td>
          </tr>
        {:else}
          <tr><td colspan="5" class="empty">Customize filtering or hide internal LAN hostnames per network or guest VLAN (covers both IPv4 and IPv6 link-local clients).</td></tr>
        {/each}
      </tbody>
    </table>
  </div>

  <div class="sec"><div class="section-title">Encrypted DNS</div><span class="badge">Advanced</span></div>
  <section class="card card-pad stack">
    <div class="fb">
      <Toggle checked={encOn} disabled={readOnly()} onchange={(v: boolean) => setEncrypted(v)} label="Encrypt lookups (DNS over TLS, HTTPS, or QUIC)" />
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
        <div class="field"><label for="es">DNS over TLS / HTTPS servers (one per line, up to 4)</label>
          <textarea id="es" class="input mono" rows="3" bind:value={encServers} disabled={readOnly()} placeholder={'tls://dns.example.com\nhttps://dns.example.net/dns-query'} class:invalid={encErr} spellcheck="false"></textarea>
          <span class="hint"><span class="mono">tls://</span> for DNS over TLS (port 853), <span class="mono">https://</span> for DNS over HTTPS. Kept as fallback when DNS over QUIC is enabled.</span>
          <span class="err">{encErr}</span>
        </div>
      {/if}
      {#if lookups}<p class="hint">The server hostname is resolved once via ISP DNS; all subsequent lookups use encrypted DNS.</p>{/if}

      <div class="sep"></div>
      <div class="fb">
        <Toggle bind:checked={dns.doq.enabled} disabled={readOnly()} label="Use DNS over QUIC (DoQ, UDP port 853)" />
        <span class="hint">Sends encrypted lookups over QUIC for lower handshake latency. Your TLS/HTTPS setting above stays intact for rollback safety.</span>
      </div>
      {#if dns.doq.enabled}
        <div class="field">
          <label for="doq-s">DNS over QUIC servers ({dns.encrypted.provider === 'dnsnova' ? 'optional — defaults to quic://your-dnsnova:853' : 'one quic:// address per line, up to 4'})</label>
          <textarea id="doq-s" class="input mono" rows="2" bind:value={doqServers} disabled={readOnly()} placeholder="quic://dns.example.com" class:invalid={doqErr} spellcheck="false"></textarea>
          <span class="hint">Supports <span class="mono">quic://host[:port]</span> and pinned addresses such as <span class="mono">quic://dns.example.com#203.0.113.10</span>.</span>
          <span class="err">{doqErr}</span>
        </div>
      {/if}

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

  <div class="sec"><div class="section-title">First-seen domains</div><span class="badge">Informational</span></div>
  <section class="card card-pad stack">
    <div class="fb">
      <Toggle bind:checked={dns.nod.enabled} disabled={readOnly()} label="Track newly observed domains" />
      <span class="hint">Off by default. Lists domains queried on your network for the first time in memory for informational review only (does not block or raise security alerts).</span>
    </div>
    {#if dns.nod.enabled}
      <div class="field">
        <label for="nod-ig">Ignore domains (optional, one per line)</label>
        <textarea id="nod-ig" class="input mono" rows="2" bind:value={nodIgnore} disabled={readOnly()} placeholder={'example.com\n*.cdn.example.net'} class:invalid={nodErr} spellcheck="false"></textarea>
        <span class="err">{nodErr}</span>
      </div>
      {#if app.status?.dns.nod}
        <div class="row wrap fstat">
          <span class="muted small">Recent first-seen domains are kept in memory only.</span>
          <button type="button" class="btn sm" disabled={nodLoading} onclick={loadNOD}><Icon name="refresh" size={14} />{nodLoading ? 'Loading…' : 'View recent'}</button>
        </div>
        {#if nodData}
          {#if nodData.state.learning}
            <p class="hint">Learning usual network domains before listing newly observed names.</p>
          {:else if nodData.domains.length === 0}
            <p class="hint">No newly observed domains recorded yet.</p>
          {:else}
            <div class="topgrid">
              {#each nodData.domains.slice(0, 25) as item}
                <div class="toprow"><span class="mono">{item.domain}</span><span class="muted">{item.type} · {since(item.time)} ago</span></div>
              {/each}
            </div>
          {/if}
        {/if}
      {/if}
    {/if}
  </section>

  {#if !readOnly()}
    <div class="sec"><div class="section-title">Temporary query log</div><span class="badge">In memory only</span></div>
    <section class="card card-pad stack">
      <p class="hint">Off by default and visible to administrators only. Captured queries stay in RAM, stop automatically when the timer expires, and are never written to disk. Starting capture is recorded in the Audit Log.</p>
      <div class="row wrap">
        <select class="input" style="width:auto" bind:value={qlMinutes} disabled={qlBusy || qlData?.state.on}>
          <option value={15}>15 minutes</option>
          <option value={60}>1 hour</option>
          <option value={360}>6 hours</option>
          <option value={1440}>24 hours</option>
        </select>
        <label class="row small muted" style="gap:6px"><input type="checkbox" bind:checked={qlFullIP} disabled={qlBusy || qlData?.state.on} />Include full client IP</label>
        {#if qlData?.state.on}
          <button type="button" class="btn danger sm" disabled={qlBusy} onclick={stopQueryLog}>Stop &amp; clear</button>
          <button type="button" class="btn sm" disabled={qlBusy} onclick={loadQueryLog}><Icon name="refresh" size={14} />Refresh</button>
        {:else}
          <button type="button" class="btn sm" disabled={qlBusy} onclick={startQueryLog}>Start capture</button>
          <button type="button" class="btn ghost sm" disabled={qlBusy} onclick={loadQueryLog}>Check status</button>
        {/if}
      </div>
      {#if qlData?.state.on}
        <div class="row">
          <input class="input mono grow" bind:value={qlSearch} placeholder="Filter by domain or client…" onkeydown={(ev: KeyboardEvent) => ev.key === 'Enter' && loadQueryLog()} />
          <button type="button" class="btn sm" disabled={qlBusy} onclick={loadQueryLog}>Filter</button>
        </div>
        <div class="table-wrap">
          <table class="t">
            <thead><tr><th>Domain</th><th>Type</th><th>Result</th><th>Source</th><th>Client</th><th>Latency</th></tr></thead>
            <tbody>
              {#each qlData.entries.slice(0, 100) as row}
                <tr>
                  <td class="mono">{row.name}</td>
                  <td class="mono">{row.type}</td>
                  <td><span class="badge {row.rcode === 'NOERROR' ? 'green' : row.source.startsWith('blocked') ? 'red' : 'amber'}">{row.rcode}</span></td>
                  <td class="muted small">{row.source}{row.group ? ` (${row.group})` : ''}</td>
                  <td class="mono small">{row.client}</td>
                  <td class="mono small">{row.ms.toFixed(1)} ms</td>
                </tr>
              {:else}
                <tr><td colspan="6" class="empty">Waiting for queries…</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <div class="form-actions sp"><button class="btn primary" onclick={save}>Save</button></div>
  {/if}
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
  .choice:hover:not(:disabled) { border-color: var(--accent-line); }
  .choice:disabled { cursor: default; opacity: .75; }
  .choice.on { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: var(--accent-soft); }
  .choice:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .fb { display: flex; flex-direction: column; gap: 6px; }
  .fb .hint { padding-left: 46px; }
  .subopts { padding-left: 16px; border-left: 2px solid var(--border); }
  .recstat { border-top: 1px solid var(--border); padding: 10px 0 0; }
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
  .chkcard:has(:disabled) { cursor: default; opacity: .75; }
  .chkcard input { margin-top: 3px; flex: none; }
  .chkcard > span { display: flex; flex-direction: column; gap: 2px; font-size: 13.5px; }
  .srcnote { margin: 0; }
  .srcnote a, .field .hint a { color: var(--accent-text); }
  .fstat { justify-content: space-between; align-items: center; gap: 10px; padding-top: 4px; border-top: 1px solid var(--border); }
  .whyres { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 6px; }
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
